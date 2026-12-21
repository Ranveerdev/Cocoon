import argparse
import asyncio
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import datetime
import json
import os
import ssl
import urllib.parse
import urllib.request
import socks
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from stem.control import Controller

KEY_FILE = ".tor_host_data/whisperer_onion.key"

def compute_spki_sha256(cert: x509.Certificate) -> str:
    spki_bytes = cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    digest = hashes.Hash(hashes.SHA256())
    digest.update(spki_bytes)
    return digest.finalize().hex(":").upper()

def fetch_live_tls(domain: str, socks_port: int):
    """Fetches the live certificate presented by domain:443 over Tor."""
    try:
        raw_sock = socks.socksocket()
        raw_sock.set_proxy(socks.SOCKS5, "127.0.0.1", socks_port, rdns=True)
        raw_sock.settimeout(12)
        raw_sock.connect((domain, 443))

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        with ctx.wrap_socket(raw_sock, server_hostname=domain) as tls_sock:
            der_cert = tls_sock.getpeercert(binary_form=True)

        cert = x509.load_der_x509_certificate(der_cert)
        return {
            "source": "live_tor_tls",
            "spki_sha256": compute_spki_sha256(cert),
            "issuer": cert.issuer.rfc4514_string(),
        }
    except Exception:
        return None

def fetch_ct_logs_cas(domain: str) -> list:
    """Queries public Certificate Transparency logs (crt.sh) for active certificates across CAs."""
    results = []
    try:
        base = "https://crt.sh"
        query = "?q=" + urllib.parse.quote(domain) + "&output=json"
        req = urllib.request.Request(base + query, headers={"User-Agent": "Cacoon-Decentralized-CA/1.0"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            entries = json.loads(resp.read().decode("utf-8"))

        now = datetime.datetime.now(datetime.timezone.utc)
        seen_ids = set()

        for entry in entries[:25]:
            cert_id = entry.get("id")
            if not cert_id or cert_id in seen_ids:
                continue
            seen_ids.add(cert_id)

            not_after_str = entry.get("not_after", "")
            try:
                not_after = datetime.datetime.fromisoformat(not_after_str).replace(tzinfo=datetime.timezone.utc)
                if not_after < now:
                    continue
            except Exception:
                pass

            results.append({
                "source": "ct_log",
                "issuer": entry.get("issuer_name", "unknown"),
                "common_name": entry.get("common_name", ""),
            })
    except Exception:
        pass
    return results

def fetch_dns_caa(domain: str) -> list:
    """Fetches DNS CAA records (Type 257) via DNS-over-HTTPS to verify authorized CAs."""
    authorized_cas = []
    try:
        base = "https://cloudflare-dns.com"
        query = "?name=" + urllib.parse.quote(domain) + "&type=CAA"
        req = urllib.request.Request(base + query, headers={"Accept": "application/dns-json"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))

        for ans in data.get("Answer", []):
            if ans.get("type") == 257:
                raw_data = ans.get("data", "").lower()
                if "issue" in raw_data:
                    authorized_cas.append(raw_data)
    except Exception:
        pass
    return authorized_cas

def evaluate_multi_ca_consensus(domain: str, socks_port: int) -> dict:
    """Runs Live Tor TLS, CT Logs, and DNS CAA checks in parallel for majority consensus."""
    clean_domain = domain.replace("https://", "").replace("http://", "").split("/")[0].strip()

    with ThreadPoolExecutor(max_workers=3) as pool:
        f_tls = pool.submit(fetch_live_tls, clean_domain, socks_port)
        f_ct = pool.submit(fetch_ct_logs_cas, clean_domain)
        f_caa = pool.submit(fetch_dns_caa, clean_domain)

        live_tls = f_tls.result()
        ct_entries = f_ct.result()
        caa_records = f_caa.result()

    if not live_tls:
        return {"status": "error", "domain": clean_domain, "error": "Live TLS fetch failed"}

    ct_issuers = [e["issuer"] for e in ct_entries if e.get("issuer")]
    ct_majority_issuer = None
    ct_vote_ratio = "0/0"

    if ct_issuers:
        counts = Counter(ct_issuers)
        ct_majority_issuer, top_votes = counts.most_common(1)[0]
        ct_vote_ratio = f"{top_votes}/{len(ct_issuers)}"

    live_issuer = live_tls["issuer"]
    ca_hijack_suspected = False
    reasons = []

    if ct_majority_issuer:
        live_org = next((p for p in live_issuer.split(",") if p.strip().startswith("O=")), live_issuer)
        if live_org not in ct_majority_issuer and len(ct_issuers) >= 3:
            ca_hijack_suspected = True
            reasons.append(f"Live CA ({live_org}) disagrees with CT Log Majority ({ct_vote_ratio} votes)")

    if caa_records:
        live_lower = live_issuer.lower()
        ca_domain_hints = {
            "let's encrypt": "letsencrypt.org",
            "google trust": "pki.goog",
            "digicert": "digicert.com",
            "cloudflare": "cloudflare.com",
            "sectigo": "sectigo.com",
            "globalsign": "globalsign.com",
            "amazon": "amazontrust.com",
        }
        matched_hint = next((dom for name, dom in ca_domain_hints.items() if name in live_lower), None)
        if matched_hint and not any(matched_hint in rec for rec in caa_records):
            ca_hijack_suspected = True
            reasons.append(f"Live CA ({matched_hint}) violates DNS CAA policy: {caa_records}")

    if ca_hijack_suspected:
        return {
            "status": "hijack_alert",
            "domain": clean_domain,
            "spki_sha256": live_tls["spki_sha256"],
            "live_issuer": live_issuer,
            "ct_majority_issuer": ct_majority_issuer,
            "ct_votes": ct_vote_ratio,
            "caa_records": caa_records,
            "reasons": reasons,
        }

    return {
        "status": "success",
        "domain": clean_domain,
        "spki_sha256": live_tls["spki_sha256"],
        "issuer_ca": live_issuer,
        "ct_votes": ct_vote_ratio,
        "caa_checked": len(caa_records) > 0,
    }

def start_tor_onion_service(local_port: int, control_port: int):
    controller = Controller.from_port(port=control_port)
    controller.authenticate()

    os.makedirs(os.path.dirname(KEY_FILE), exist_ok=True)
    response = None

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

    if response is None:
        response = controller.create_ephemeral_hidden_service(
            {local_port: local_port},
            key_type="NEW",
            key_content="ED25519-V3",
            await_publication=True,
        )
        if getattr(response, "private_key", None):
            with open(KEY_FILE, "w", encoding="utf-8") as f:
                f.write(response.private_key.strip())

    onion_address = f"{response.service_id}.onion"
    print(f"[+] Permanent Whisperer online at: {onion_address}:{local_port}")
    return controller, onion_address

async def handle_peer_stream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, socks_port: int):
    print("[+] Client connected to Whisperer.")
    loop = asyncio.get_running_loop()

    async def process_request(packet: dict):
        req_id = packet.get("id")
        domain = packet.get("domain", "").strip()
        print(f"[*] Multi-CA check: {domain}")

        result = await loop.run_in_executor(None, evaluate_multi_ca_consensus, domain, socks_port)
        response = {"id": req_id, "type": "cert_response", "data": result}

        try:
            writer.write((json.dumps(response) + "\n").encode("utf-8"))
            await writer.drain()
            print(f"[>] Verdict for {domain}: {result['status']} (CT Votes: {result.get('ct_votes', 'n/a')})")
        except Exception:
            pass

    try:
        while True:
            line = await reader.readline()
            if not line:
                break
            try:
                packet = json.loads(line.decode("utf-8").strip())
                if packet.get("type") == "cert_request":
                    asyncio.create_task(process_request(packet))
            except json.JSONDecodeError:
                pass
    except Exception:
        pass
    finally:
        writer.close()
        await writer.wait_closed()

async def main():
    parser = argparse.ArgumentParser(description="Cacoon Multi-CA Consensus Whisperer")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--socks-port", type=int, default=9150)
    parser.add_argument("--control-port", type=int, default=9151)
    args = parser.parse_args()

    controller, _ = start_tor_onion_service(args.port, args.control_port)
    server = await asyncio.start_server(
        lambda r, w: handle_peer_stream(r, w, args.socks_port),
        "127.0.0.1",
        args.port,
    )

    try:
        async with server:
            print("[*] Listening for Multi-CA verification requests...")
            await server.serve_forever()
    finally:
        controller.close()

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n[*] Whisperer stopped.")