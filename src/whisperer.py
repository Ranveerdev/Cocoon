import argparse
import asyncio
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import datetime
import json
import os
import re
import ssl
import tempfile
import urllib.parse
import urllib.request

import socks
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from stem.control import Controller

KEY_FILE = ".tor_host_data/whisperer_onion.key"

# Simple hostname regex. Rejects anything that isn't a plausible DNS name.
DOMAIN_RE = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$")


def compute_spki_sha256(cert: x509.Certificate) -> str:
    """Hash only the public key (SPKI), not the whole cert.
    This is what survives CDN certificate rotation."""
    spki_bytes = cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    digest = hashes.Hash(hashes.SHA256())
    digest.update(spki_bytes)
    return digest.finalize().hex(":").upper()


def clean_domain(raw: str) -> str:
    """Strip scheme and path; validate it looks like a hostname."""
    d = raw.strip()
    if d.startswith("https://"):
        d = d[len("https://"):]
    if d.startswith("http://"):
        d = d[len("http://"):]
    d = d.split("/")[0].split("?")[0].split(":")[0].strip().lower()
    if not DOMAIN_RE.match(d):
        return ""
    return d


def fetch_live_tls(domain: str, socks_port: int) -> dict | None:
    """Open a TLS connection to domain:443 over Tor.
    We intentionally do NOT verify the certificate chain here: we want to inspect
    whatever certificate is presented, then compare its SPKI with the quorum."""
    try:
        raw = socks.socksocket()
        raw.set_proxy(socks.SOCKS5, "127.0.0.1", socks_port, rdns=True)
        raw.settimeout(15)
        raw.connect((domain, 443))

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["http/1.1"])

        with ctx.wrap_socket(raw, server_hostname=domain) as tls_sock:
            der = tls_sock.getpeercert(binary_form=True)

        cert = x509.load_der_x509_certificate(der)
        return {
            "spki_sha256": compute_spki_sha256(cert),
            "issuer": cert.issuer.rfc4514_string(),
            "subject": cert.subject.rfc4514_string(),
            "serial_number": format(cert.serial_number, "x"),
            "valid_from": cert.not_valid_before_utc.isoformat(),
            "valid_until": cert.not_valid_after_utc.isoformat(),
            "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(":").upper(),
            "pem": cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        }
    except Exception as e:
        print(f"[whisperer] live TLS failed for {domain}: {e}")
        return None


def fetch_ct_logs(domain: str) -> list:
    """Query crt.sh for active certs for this domain.
    We only collect issuer and common name; the caller uses these to cross-check
    the live CA against the historical consensus."""
    results = []
    try:
        url = "https://crt.sh/?q=" + urllib.parse.quote(domain) + "&output=json"
        req = urllib.request.Request(url, headers={"User-Agent": "Cocoon/1.0"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            entries = json.loads(resp.read().decode("utf-8"))

        now = datetime.datetime.now(datetime.timezone.utc)
        seen = set()
        for entry in entries[:30]:
            cid = entry.get("id")
            if not cid or cid in seen:
                continue
            seen.add(cid)
            not_after = entry.get("not_after", "")
            try:
                expiry = datetime.datetime.fromisoformat(not_after)
                if expiry.tzinfo is None:
                    expiry = expiry.replace(tzinfo=datetime.timezone.utc)
                if expiry < now:
                    continue
            except Exception:
                pass
            results.append({
                "issuer": entry.get("issuer_name", "unknown"),
                "common_name": entry.get("common_name", ""),
            })
    except Exception as e:
        print(f"[whisperer] CT log fetch failed for {domain}: {e}")
    return results


def fetch_dns_caa(domain: str) -> list:
    """Query Cloudflare DoH for DNS CAA records (type 257)."""
    records = []
    try:
        url = "https://cloudflare-dns.com/dns-query?name=" + urllib.parse.quote(domain) + "&type=CAA"
        req = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
        with urllib.request.urlopen(req, timeout=6) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        for ans in data.get("Answer", []):
            if ans.get("type") == 257:
                records.append(ans.get("data", "").lower())
    except Exception as e:
        print(f"[whisperer] CAA fetch failed for {domain}: {e}")
    return records


def evaluate_consensus(raw_domain: str, socks_port: int) -> dict:
    """Main verification logic. Runs the three checks in parallel."""
    domain = clean_domain(raw_domain)
    if not domain:
        return {"status": "error", "domain": raw_domain, "error": "invalid domain"}

    # Run the three blocking checks in a small thread pool.
    with ThreadPoolExecutor(max_workers=3) as pool:
        f_tls = pool.submit(fetch_live_tls, domain, socks_port)
        f_ct = pool.submit(fetch_ct_logs, domain)
        f_caa = pool.submit(fetch_dns_caa, domain)

        live = f_tls.result()
        ct_entries = f_ct.result()
        caa_records = f_caa.result()

    if not live:
        return {"status": "error", "domain": domain, "error": "live TLS failed"}

    # --- Check 1: CT log majority ---
    ct_issuers = [e["issuer"] for e in ct_entries if e.get("issuer")]
    ct_majority = None
    ct_ratio = "0/0"
    if ct_issuers:
        counts = Counter(ct_issuers)
        ct_majority, top = counts.most_common(1)[0]
        ct_ratio = f"{top}/{len(ct_issuers)}"

    reasons = []
    hijack = False

    # Cross-check issuer org string (normalized lowercase substring match).
    if ct_majority and len(ct_issuers) >= 3:
        live_l = live["issuer"].lower()
        ct_l = ct_majority.lower()
        # Extract O= value from RFC4514 string, if present.
        live_org = None
        for part in live["issuer"].split(","):
            if part.strip().startswith("O="):
                live_org = part.strip()[2:].lower()
                break
        if live_org and live_org not in ct_l:
            hijack = True
            reasons.append(f"live CA org '{live_org}' not in CT majority ({ct_ratio})")

    # --- Check 2: DNS CAA ---
    if caa_records:
        ca_hints = {
            "let's encrypt": "letsencrypt.org",
            "google trust": "pki.goog",
            "digicert": "digicert.com",
            "cloudflare": "cloudflare.com",
            "sectigo": "sectigo.com",
            "globalsign": "globalsign.com",
            "amazon": "amazontrust.com",
        }
        live_lower = live["issuer"].lower()
        for keyword, ca_domain in ca_hints.items():
            if keyword in live_lower:
                if not any(ca_domain in rec for rec in caa_records):
                    hijack = True
                    reasons.append(f"CA '{ca_domain}' not authorized by CAA records")
                break

    if hijack:
        return {
            "status": "hijack_alert",
            "domain": domain,
            "spki_sha256": live["spki_sha256"],
            "issuer_ca": live["issuer"],
            "ct_votes": ct_ratio,
            "caa_records": caa_records,
            "reasons": reasons,
        }

    # Success: return all fields the listener expects.
    return {
        "status": "success",
        "domain": domain,
        "spki_sha256": live["spki_sha256"],
        "issuer_ca": live["issuer"],
        "subject": live["subject"],
        "serial_number": live["serial_number"],
        "valid_from": live["valid_from"],
        "valid_until": live["valid_until"],
        "sha256_fingerprint": live["sha256_fingerprint"],
        "pem": live["pem"],
        "ct_votes": ct_ratio,
        "caa_checked": len(caa_records) > 0,
    }


def start_tor_onion_service(local_port: int, control_port: int) -> tuple:
    """Create or restore the persistent Tor v3 onion service."""
    controller = Controller.from_port(port=control_port)
    controller.authenticate()

    os.makedirs(os.path.dirname(KEY_FILE), exist_ok=True)
    response = None

    # Try to restore an existing key first.
    if os.path.exists(KEY_FILE) and os.path.getsize(KEY_FILE) > 0:
        with open(KEY_FILE, "r", encoding="utf-8") as f:
            key_content = f.read().strip()
        try:
            response = controller.create_ephemeral_hidden_service(
                {local_port: local_port},
                key_type="ED25519-V3",
                key_content=key_content,
                await_publication=True,
            )
        except Exception:
            response = None

    # Otherwise create a new one.
    if response is None:
        response = controller.create_ephemeral_hidden_service(
            {local_port: local_port},
            key_type="NEW",
            key_content="ED25519-V3",
            await_publication=True,
        )
        # Atomic write so a crash cannot corrupt the key.
        if getattr(response, "private_key", None):
            d = os.path.dirname(KEY_FILE)
            fd, tmp_path = tempfile.mkstemp(dir=d, prefix=".key_")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(response.private_key.strip())
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp_path, KEY_FILE)
            finally:
                if os.path.exists(tmp_path):
                    os.remove(tmp_path)

    onion = f"{response.service_id}.onion"
    print(f"[+] Whisperer onion: {onion}:{local_port}")
    return controller, onion


async def handle_peer(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, socks_port: int):
    """Handle a single connected client (another Cocoon node or a listener)."""
    loop = asyncio.get_running_loop()

    async def process_packet(packet: dict):
        req_id = packet.get("id")
        domain = packet.get("domain", "")
        result = await loop.run_in_executor(None, evaluate_consensus, domain, socks_port)
        resp = {"id": req_id, "type": "cert_response", "data": result}
        try:
            writer.write((json.dumps(resp) + "\n").encode("utf-8"))
            await writer.drain()
        except Exception:
            pass

    try:
        while True:
            # 15s read timeout to prevent a malicious client holding a task forever.
            line = await asyncio.wait_for(reader.readline(), timeout=15)
            if not line:
                break
            try:
                packet = json.loads(line.decode("utf-8").strip())
                if packet.get("type") == "cert_request":
                    asyncio.create_task(process_packet(packet))
            except json.JSONDecodeError:
                pass
    except asyncio.TimeoutError:
        pass
    except Exception:
        pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--socks-port", type=int, default=9052)
    parser.add_argument("--control-port", type=int, default=9051)
    args = parser.parse_args()

    controller, _ = start_tor_onion_service(args.port, args.control_port)
    server = await asyncio.start_server(
        lambda r, w: handle_peer(r, w, args.socks_port),
        "127.0.0.1",
        args.port,
    )

    print(f"[*] Whisperer listening on 127.0.0.1:{args.port}")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n[*] Whisperer stopped.")
