import asyncio
import json
import os
import uuid
import socks

# Defaults assume standard Tor daemon or Tor Browser.
TOR_SOCKS_PORT = 9052
WHISPERER_ONION = "YOUR_WHISPERER_ADDRESS.onion"
WHISPERER_PORT = 9000


async def read_responses(reader: asyncio.StreamReader):
    while True:
        line = await reader.readline()
        if not line:
            print("[-] Whisperer disconnected.")
            break
        try:
            packet = json.loads(line.decode("utf-8"))
        except json.JSONDecodeError:
            continue

        if packet.get("type") != "cert_response":
            continue

        data = packet.get("data", {})
        status = data.get("status")
        domain = data.get("domain", "?")

        if status == "success":
            print("\n" + "=" * 60)
            print(f"SUCCESS for {domain}")
            print("=" * 60)
            print(f"Subject     : {data.get('subject')}")
            print(f"Issuer      : {data.get('issuer_ca')}")
            print(f"Serial      : {data.get('serial_number')}")
            print(f"Valid From  : {data.get('valid_from')}")
            print(f"Valid Until : {data.get('valid_until')}")
            print(f"SPKI-SHA256 : {data.get('spki_sha256')}")
            print(f"Cert SHA256 : {data.get('sha256_fingerprint')}")
            print(f"CT votes    : {data.get('ct_votes')}")
            print("-" * 60)
            print(data.get("pem", "").strip())
            print("=" * 60 + "\n")

            os.makedirs("certs", exist_ok=True)
            path = os.path.join("certs", f"{domain}.pem")
            with open(path, "w", encoding="utf-8") as f:
                f.write(data.get("pem", ""))
            print(f"[+] Saved {path}")

        elif status == "hijack_alert":
            print("\n" + "!" * 60)
            print(f"HIJACK ALERT for {domain}")
            print("!" * 60)
            print(f"Reasons: {data.get('reasons')}")
            print("!" * 60 + "\n")

        else:
            print(f"[!] Error for {domain}: {data.get('error')}")


async def send_requests(writer: asyncio.StreamWriter):
    loop = asyncio.get_running_loop()
    while True:
        try:
            domain = await loop.run_in_executor(None, input, "domain> ")
        except EOFError:
            return
        domain = domain.strip()
        if not domain:
            continue
        req = {"id": str(uuid.uuid4()), "type": "cert_request", "domain": domain}
        writer.write((json.dumps(req) + "\n").encode("utf-8"))
        await writer.drain()


async def main():
    loop = asyncio.get_running_loop()

    def dial() -> socks.socksocket:
        s = socks.socksocket()
        s.set_proxy(socks.SOCKS5, "127.0.0.1", TOR_SOCKS_PORT, rdns=True)
        s.settimeout(30)
        s.connect((WHISPERER_ONION, WHISPERER_PORT))
        s.setblocking(False)
        return s

    print(f"[*] Dialing {WHISPERER_ONION}:{WHISPERER_PORT} over Tor...")
    sock = await loop.run_in_executor(None, dial)
    reader, writer = await asyncio.open_connection(sock=sock)
    print("[+] Connected. Type a domain (e.g. example.com).")

    try:
        await asyncio.gather(
            read_responses(reader),
            send_requests(writer),
        )
    finally:
        writer.close()
        await writer.wait_closed()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n[*] Listener stopped.")
