import argparse
import asyncio
from collections import Counter
import datetime
from email import parser
import json
import os
import ssl
import tempfile
import uuid
import socks
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID

verified_cache = {}
in_flight_checks = {}
leaf_ctx_cache = {}

def compute_spki_sha256(cert: x509.Certificate) -> str:
    spki_bytes = cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    digest = hashes.Hash(hashes.SHA256())
    digest.update(spki_bytes)
    return digest.finalize().hex(":").upper()

class WhispererPeer:
    def __init__(self, onion_addr: str, port: int, socks_port: int):
        self.onion_addr = onion_addr
        self.port = port
        self.socks_port = socks_port
        self.reader = None
        self.writer = None
        self.pending = {}
        self.lock = asyncio.Lock()

    async def ensure_connected(self):
        if self.writer and not self.writer.is_closing():
            return
        async with self.lock:
            if self.writer and not self.writer.is_closing():
                return
            loop = asyncio.get_running_loop()

            def _socks_dial():
                s = socks.socksocket()
                s.set_proxy(socks.SOCKS5, "127.0.0.1", self.socks_port, rdns=True)
                s.settimeout(25)
                s.connect((self.onion_addr, self.port))
                s.setblocking(False)
                return s

            sock = await loop.run_in_executor(None, _socks_dial)
            self.reader, self.writer = await asyncio.open_connection(sock=sock)
            asyncio.create_task(self._read_loop())
            print(f"[+] Connected to Whisperer: {self.onion_addr[:16]}...:{self.port}")

    async def _read_loop(self):
        try:
            while True:
                line = await self.reader.readline()
                if not line:
                    break
                packet = json.loads(line.decode("utf-8").strip())
                req_id = packet.get("id")
                if req_id in self.pending:
                    self.pending.pop(req_id).set_result(packet.get("data", {}))
        except Exception:
            pass
        finally:
            if self.writer:
                self.writer.close()

    async def query_domain(self, domain: str, timeout: float):
        req_id = str(uuid.uuid4())
        try:
            await self.ensure_connected()
            fut = asyncio.get_running_loop().create_future()
            self.pending[req_id] = fut

            msg = json.dumps({"id": req_id, "type": "cert_request", "domain": domain}) + "\n"
            self.writer.write(msg.encode("utf-8"))
            await self.writer.drain()

            res = await asyncio.wait_for(fut, timeout=timeout)
            status = res.get("status")
            if status == "hijack_alert":
                print(f"[!] HIJACK ALERT from Whisperer for {domain}: {res.get('reasons')}")
                return None
            if status != "success":
                return None

            return res.get("spki_sha256")
        except Exception:
            self.pending.pop(req_id, None)
            return None

class QuorumManager:
    def __init__(self, peers_config_path: str, socks_port: int):
        with open(peers_config_path, "r", encoding="utf-8") as f:
            cfg = json.load(f)

        self.quorum_required = cfg.get("quorum_required", 1)
        self.timeout = cfg.get("timeout_seconds", 18)
        self.peers = []

        for entry in cfg.get("whisperers", []):
            if "replace_with_" in entry:
                continue
            host, _, port_str = entry.partition(":")
            port = int(port_str) if port_str else 9000
            self.peers.append(WhispererPeer(host.strip(), port, socks_port))

        if not self.peers:
            raise RuntimeError("No valid .onion addresses found in peers.json!")

    async def _fetch_quorum_spki(self, domain: str):
        if domain in in_flight_checks:
            return await in_flight_checks[domain]

        loop = asyncio.get_running_loop()
        fut = loop.create_future()
        in_flight_checks[domain] = fut

        try:
            tasks = [peer.query_domain(domain, self.timeout) for peer in self.peers]
            results = await asyncio.gather(*tasks)
            valid_votes = [r for r in results if r is not None]

            if not valid_votes:
                fut.set_result((None, 0))
                return None, 0

            counts = Counter(valid_votes)
            top_spki, vote_count = counts.most_common(1)[0]
            fut.set_result((top_spki, vote_count))
            return top_spki, vote_count
        finally:
            in_flight_checks.pop(domain, None)

    async def verify_spki(self, domain: str, direct_spki: str) -> bool:
        if domain in verified_cache:
            return verified_cache[domain] == direct_spki

        top_spki, vote_count = await self._fetch_quorum_spki(domain)
        if not top_spki:
            print(f"[!] Quorum unreachable for {domain} (0/{len(self.peers)} responded)")
            return False

        if vote_count >= self.quorum_required and top_spki == direct_spki:
            verified_cache[domain] = top_spki
            print(f"[✓] Verified {domain} | Quorum {vote_count}/{len(self.peers)} | SPKI {top_spki[:17]}...")
            return True

        print(f"[!] SECURITY ALERT: Certificate mismatch for {domain}!")
        print(f"    Quorum Consensus ({vote_count}/{len(self.peers)}): {top_spki}")
        print(f"    Local Direct TLS           : {direct_spki}")
        return False

def get_leaf_ssl_context(domain: str, ca_cert: x509.Certificate, ca_key) -> ssl.SSLContext:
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
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(domain)]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    cert_pem = leaf_cert.public_bytes(serialization.Encoding.PEM)
    key_pem = ca_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )

    with tempfile.NamedTemporaryFile(delete=False, suffix=".pem") as tf:
        tf.write(cert_pem + key_pem)
        temp_path = tf.name

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.set_alpn_protocols(["http/1.1"])
    ctx.load_cert_chain(certfile=temp_path)
    os.remove(temp_path)

    leaf_ctx_cache[domain] = ctx
    return ctx

async def relay_stream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    try:
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
    except Exception:
        pass
    finally:
        writer.close()

async def handle_proxy_connection(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    quorum: QuorumManager,
    ca_cert: x509.Certificate,
    ca_key,
):
    try:
        req_line = await client_reader.readline()
        if not req_line:
            return

        parts = req_line.decode("latin1").strip().split()
        if len(parts) < 2 or parts[0].upper() != "CONNECT":
            client_writer.write(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
            await client_writer.drain()
            return

        while True:
            line = await client_reader.readline()
            if not line or line == b"\r\n":
                break

        domain, _, port_str = parts[1].partition(":")
        port = int(port_str) if port_str else 443

        upstream_ctx = ssl.create_default_context()
        upstream_ctx.set_alpn_protocols(["http/1.1"])
        up_reader, up_writer = await asyncio.open_connection(domain, port, ssl=upstream_ctx)

        der_cert = up_writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
        direct_cert = x509.load_der_x509_certificate(der_cert)
        direct_spki = compute_spki_sha256(direct_cert)

        if not await quorum.verify_spki(domain, direct_spki):
            up_writer.close()
            client_writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            await client_writer.drain()
            return

        client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await client_writer.drain()

        leaf_ctx = get_leaf_ssl_context(domain, ca_cert, ca_key)
        loop = asyncio.get_running_loop()
        transport = client_writer.transport
        new_transport = await loop.start_tls(
            transport, transport.get_protocol(), leaf_ctx, server_side=True
        )
        client_writer._transport = new_transport

        await asyncio.gather(
            relay_stream(client_reader, up_writer),
            relay_stream(up_reader, client_writer),
        )
    except Exception as e:
        print(f"[!] Connection failed: {e}")
    finally:
        client_writer.close()

async def main():
    parser = argparse.ArgumentParser(description="Cacoon Local TLS Verifying Proxy")
    parser.add_argument("--host", default="127.0.0.1", help="Local proxy bind address")
    parser.add_argument("--port", type=int, default=8080, help="Local proxy bind port")
    parser.add_argument("--socks-port", type=int, default=9052, help="Local Tor SOCKS5 port")
    parser.add_argument("--peers", default="peers.json", help="Path to peers.json")
    parser.add_argument("--ca-cert", required=True, help="Path to local Root CA .crt")
    parser.add_argument("--ca-key", required=True, help="Path to local Root CA .key")
    args = parser.parse_args()
    with open(args.ca_cert, "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read())
    with open(args.ca_key, "rb") as f:
        ca_key = serialization.load_pem_private_key(f.read(), password=None)
        quorum = QuorumManager(args.peers, args.socks_port)
        server = await asyncio.start_server(
            lambda r, w: handle_proxy_connection(r, w, quorum, ca_cert, ca_key),
            args.host,
            args.port,
        )
        print(f"[*] Cacoon TLS Verifier listening on {args.host}:{args.port} "f"(Quorum: {quorum.quorum_required}/{len(quorum.peers)})")
    async with server:
        await server.serve_forever()
if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n[*] Proxy stopped.")