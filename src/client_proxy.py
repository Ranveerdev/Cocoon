import argparse
import asyncio
from collections import Counter
import datetime
import json
import os
import re
import ssl
import tempfile
import uuid

import socks
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID

# --- Simple in-memory caches so we don't hit Tor on every request ---
verified_cache = {}       # domain -> verified SPKI hash
in_flight_checks = {}     # domain -> asyncio.Future for pending quorum check
leaf_ctx_cache = {}       # domain -> ssl.SSLContext with minted leaf cert

# Same hostname regex as the whisperer.
DOMAIN_RE = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$")


def compute_spki_sha256(cert: x509.Certificate) -> str:
    spki_bytes = cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    digest = hashes.Hash(hashes.SHA256())
    digest.update(spki_bytes)
    return digest.finalize().hex(":").upper()


def clean_domain(raw: str) -> str:
    d = raw.strip().lower()
    if d.startswith("https://"):
        d = d[len("https://"):]
    if d.startswith("http://"):
        d = d[len("http://"):]
    d = d.split("/")[0].split(":")[0]
    if not DOMAIN_RE.match(d):
        return ""
    return d


class WhispererPeer:
    """One persistent Tor connection to a single Whisperer node."""

    def __init__(self, onion: str, port: int, socks_port: int):
        self.onion = onion
        self.port = port
        self.socks_port = socks_port
        self.reader = None
        self.writer = None
        self.pending = {}            # req_id -> asyncio.Future
        self.connect_lock = asyncio.Lock()

    async def ensure_connected(self):
        if self.writer and not self.writer.is_closing():
            return
        async with self.connect_lock:
            if self.writer and not self.writer.is_closing():
                return

            loop = asyncio.get_running_loop()

            def dial():
                s = socks.socksocket()
                s.set_proxy(socks.SOCKS5, "127.0.0.1", self.socks_port, rdns=True)
                s.settimeout(25)
                s.connect((self.onion, self.port))
                s.setblocking(False)
                return s

            sock = await loop.run_in_executor(None, dial)
            self.reader, self.writer = await asyncio.open_connection(sock=sock)
            asyncio.create_task(self._reader_loop())
            print(f"[+] Connected to whisperer {self.onion[:12]}...")

    async def _reader_loop(self):
        try:
            while True:
                line = await self.reader.readline()
                if not line:
                    break
                try:
                    pkt = json.loads(line.decode("utf-8"))
                except json.JSONDecodeError:
                    continue
                req_id = pkt.get("id")
                if req_id in self.pending:
                    fut = self.pending.pop(req_id)
                    if not fut.done():
                        fut.set_result(pkt.get("data", {}))
        except Exception:
            pass
        finally:
            if self.writer:
                self.writer.close()

    async def query(self, domain: str, timeout: float):
        """Ask this peer for the SPKI of `domain`. Returns SPKI string or None."""
        req_id = str(uuid.uuid4())
        try:
            await self.ensure_connected()
            fut = asyncio.get_running_loop().create_future()
            self.pending[req_id] = fut
            msg = json.dumps({"id": req_id, "type": "cert_request", "domain": domain}) + "\n"
            self.writer.write(msg.encode("utf-8"))
            await self.writer.drain()
            res = await asyncio.wait_for(fut, timeout=timeout)
            if res.get("status") != "success":
                print(f"[!] Peer returned {res.get('status')} for {domain}: {res.get('reasons', res.get('error'))}")
                return None
            return res.get("spki_sha256")
        except Exception:
            self.pending.pop(req_id, None)
            return None


class QuorumManager:
    """Loads peers.json and coordinates the majority SPKI vote."""

    def __init__(self, peers_path: str, socks_port: int):
        with open(peers_path, "r", encoding="utf-8") as f:
            cfg = json.load(f)

        self.quorum_required = int(cfg.get("quorum_required", 1))
        self.timeout = float(cfg.get("timeout_seconds", 18))
        self.peers = []

        for entry in cfg.get("whisperers", []):
            if "replace_with_" in entry:
                continue
            host, _, port_s = entry.partition(":")
            port = int(port_s) if port_s else 9000
            self.peers.append(WhispererPeer(host.strip(), port, socks_port))

        if not self.peers:
            raise RuntimeError("No peers configured in peers.json")

    async def consensus_spki(self, domain: str):
        """Returns (top_spki, vote_count) or (None, 0)."""
        if domain in in_flight_checks:
            return await in_flight_checks[domain]

        loop = asyncio.get_running_loop()
        fut = loop.create_future()
        in_flight_checks[domain] = fut

        try:
            results = await asyncio.gather(
                *[p.query(domain, self.timeout) for p in self.peers]
            )
            valid = [r for r in results if r]
            if not valid:
                fut.set_result((None, 0))
                return None, 0

            counts = Counter(valid)
            spki, votes = counts.most_common(1)[0]
            fut.set_result((spki, votes))
            return spki, votes
        finally:
            in_flight_checks.pop(domain, None)

    async def verify(self, domain: str, direct_spki: str) -> bool:
        if domain in verified_cache:
            return verified_cache[domain] == direct_spki

        top_spki, votes = await self.consensus_spki(domain)
        if not top_spki:
            print(f"[!] Quorum unreachable for {domain}")
            return False

        if votes >= self.quorum_required and top_spki == direct_spki:
            verified_cache[domain] = top_spki
            print(f"[✓] {domain} verified ({votes}/{len(self.peers)})")
            return True

        print(f"[!] MISMATCH for {domain}")
        print(f"    quorum : {top_spki}")
        print(f"    local  : {direct_spki}")
        return False


def mint_leaf_context(domain: str, ca_cert: x509.Certificate, ca_key) -> ssl.SSLContext:
    """Create an SSLContext with a leaf certificate signed by the local CA."""
    if domain in leaf_ctx_cache:
        return leaf_ctx_cache[domain]

    now = datetime.datetime.now(datetime.timezone.utc)
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)]))
        .issuer_name(ca_cert.subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(domain)]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    cert_pem = leaf_cert.public_bytes(serialization.Encoding.PEM)
    key_pem = ca_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )

    # Write cert+key into a temp file for load_cert_chain.
    fd, tmp = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(cert_pem + key_pem)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.set_alpn_protocols(["http/1.1"])
        ctx.load_cert_chain(certfile=tmp)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)

    leaf_ctx_cache[domain] = ctx
    return ctx


async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter):
    """Bidirectional byte relay helper."""
    try:
        while True:
            chunk = await src.read(65536)
            if not chunk:
                break
            dst.write(chunk)
            await dst.drain()
    except Exception:
        pass
    finally:
        try:
            dst.close()
        except Exception:
            pass


async def handle_client(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    quorum: QuorumManager,
    ca_cert: x509.Certificate,
    ca_key,
):
    try:
        # 1. Read HTTP CONNECT line.
        req_line = await asyncio.wait_for(client_reader.readline(), timeout=10)
        if not req_line:
            return
        parts = req_line.decode("latin1").strip().split()
        if len(parts) < 2 or parts[0].upper() != "CONNECT":
            client_writer.write(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
            await client_writer.drain()
            return

        # Drain remaining headers.
        while True:
            line = await client_reader.readline()
            if not line or line in (b"\r\n", b"\n"):
                break

        host, _, port_s = parts[1].partition(":")
        port = int(port_s) if port_s else 443
        domain = clean_domain(host)
        if not domain:
            client_writer.write(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            await client_writer.drain()
            return

        # 2. Open DIRECT TLS to the real server to extract its SPKI.
        #    This is the "data plane". It is intentionally direct, not Tor.
        upstream_ctx = ssl.create_default_context()
        upstream_ctx.set_alpn_protocols(["http/1.1"])
        up_reader, up_writer = await asyncio.open_connection(domain, port, ssl=upstream_ctx)

        der = up_writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
        direct_cert = x509.load_der_x509_certificate(der)
        direct_spki = compute_spki_sha256(direct_cert)

        # 3. Ask the quorum.
        if not await quorum.verify(domain, direct_spki):
            up_writer.close()
            client_writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            await client_writer.drain()
            return

        # 4. Send 200 and start TLS on the client side with a minted leaf cert.
        client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await client_writer.drain()

        leaf_ctx = mint_leaf_context(domain, ca_cert, ca_key)

        # Use loop.start_tls correctly: it takes the transport and protocol.
        loop = asyncio.get_running_loop()
        old_transport = client_writer.transport
        protocol = old_transport.get_protocol()

        new_transport = await loop.start_tls(
            old_transport,
            protocol,
            leaf_ctx,
            server_side=True,
        )

        # Rebind the writer/reader to the new TLS transport so we can relay.
        client_writer._transport = new_transport
        # The StreamReader will continue to read from the same protocol.

        # 5. Relay bytes in both directions until one side closes.
        await asyncio.gather(
            pipe(client_reader, up_writer),
            pipe(up_reader, client_writer),
        )
    except Exception as e:
        print(f"[!] proxy error: {e}")
    finally:
        try:
            client_writer.close()
        except Exception:
            pass


async def main():
    parser = argparse.ArgumentParser(description="Cocoon TLS Verifying Proxy")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--socks-port", type=int, default=9052)
    parser.add_argument("--peers", default="peers.json")
    parser.add_argument("--ca-cert", required=True)
    parser.add_argument("--ca-key", required=True)
    args = parser.parse_args()

    with open(args.ca_cert, "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read())
    with open(args.ca_key, "rb") as f:
        ca_key = serialization.load_pem_private_key(f.read(), password=None)

    quorum = QuorumManager(args.peers, args.socks_port)

    server = await asyncio.start_server(
        lambda r, w: handle_client(r, w, quorum, ca_cert, ca_key),
        args.host,
        args.port,
    )

    print(f"[*] Cocoon proxy on {args.host}:{args.port} (quorum {quorum.quorum_required}/{len(quorum.peers)})")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n[*] Proxy stopped.")
