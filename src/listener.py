import asyncio
import json
import os
import uuid
import socks

TOR_SOCKS_PORT = 9150
SERVER_ONION = "wumm7qcnm2vaeifviiho6lgfszusz4stnphwzskuua4kgqwk3mgzj6id.onion"
SERVER_PORT = 9000


async def connect_to_whisperer(onion_addr: str, port: int):
    loop = asyncio.get_running_loop()

    def _socks_connect():
        s = socks.socksocket()
        s.set_proxy(socks.SOCKS5, "127.0.0.1", TOR_SOCKS_PORT, rdns=True)
        s.settimeout(30)
        s.connect((onion_addr, port))
        s.setblocking(False)
        return s

    while True:
        writer = None
        try:
            print(f"[*] Connecting to whisperer {onion_addr}:{port} over Tor...")
            sock = await loop.run_in_executor(None, _socks_connect)
            reader, writer = await asyncio.open_connection(sock=sock)
            print("[+] Connected! Enter a website domain (e.g., example.com) to fetch its CA certificate.\n")

            listen_task = asyncio.create_task(listen_loop(reader))
            send_task = asyncio.create_task(send_loop(writer))
            done, pending = await asyncio.wait(
                [listen_task, send_task], return_when=asyncio.FIRST_COMPLETED
            )
            for task in pending:
                task.cancel()

        except Exception as e:
            print(f"[!] Connection error: {e}")
        finally:
            if writer:
                writer.close()
                await writer.wait_closed()
            print("[*] Reconnecting in 5 seconds...")
            await asyncio.sleep(5)


async def listen_loop(reader: asyncio.StreamReader):
    """Receives the certificate payload returned by the whisperer."""
    while True:
        line = await reader.readline()
        if not line:
            print("[-] Whisperer closed the connection.")
            break

        try:
            packet = json.loads(line.decode("utf-8").strip())
            if packet.get("type") == "cert_response":
                data = packet.get("data", {})
                domain = data.get("domain")

                if data.get("status") == "success":
                    print("\n" + "=" * 60)
                    print(f"PUBLIC CERTIFICATE FOR: {domain}")
                    print("=" * 60)
                    print(f"Subject     : {data['subject']}")
                    print(f"Issued By CA: {data['issuer_ca']}")
                    print(f"Serial      : {data['serial_number']}")
                    print(f"Valid From  : {data['valid_from']}")
                    print(f"Valid Until : {data['valid_until']}")
                    print(f"SHA-256     : {data['sha256_fingerprint']}")
                    print("-" * 60)
                    print(data["pem"].strip())
                    print("=" * 60 + "\n")

                    # Save PEM certificate to local folder
                    os.makedirs("certs", exist_ok=True)
                    file_path = os.path.join("certs", f"{domain}.pem")
                    with open(file_path, "w", encoding="utf-8") as f:
                        f.write(data["pem"])
                    print(f"[+] Saved certificate file to: {file_path}\n> ", end="", flush=True)
                else:
                    print(f"\n[!] Whisperer failed to fetch cert for {domain}: {data.get('error')}\n> ", end="", flush=True)

        except json.JSONDecodeError:
            pass


async def send_loop(writer: asyncio.StreamWriter):
    """Prompts the user for a domain name and sends it to the whisperer."""
    loop = asyncio.get_running_loop()
    while True:
        domain = await loop.run_in_executor(None, input, "> ")
        domain = domain.strip()
        if not domain:
            continue

        packet = {
            "id": str(uuid.uuid4()),
            "type": "cert_request",
            "domain": domain,
        }
        writer.write((json.dumps(packet) + "\n").encode("utf-8"))
        await writer.drain()
        print(f"[*] Sent request for '{domain}' to whisperer...")


if __name__ == "__main__":
    try:
        asyncio.run(connect_to_whisperer(SERVER_ONION, SERVER_PORT))
    except KeyboardInterrupt:
        print("\nListener stopped.")
