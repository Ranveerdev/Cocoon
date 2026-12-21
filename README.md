# Cacoon — Decentralized CA Verification Proxy over Tor


<img width="400" height="225" alt="2026-12-21 22-56-03" src="https://github.com/user-attachments/assets/dc3f849e-f638-49ab-ab3d-af788683a291" />




**Cacoon** is a lightweight, zero-blockchain decentralized Certificate Authority (CA) verification system that protects HTTPS traffic against localized Man-in-the-Middle (MITM) interception, rogue Root CAs, and single-CA compromises.

Instead of blindly trusting a single local TLS handshake over an untrusted network, Cacoon separates the **verification control plane** (routed anonymously through a quorum of Tor v3 `.onion` Whisperer nodes) from the **browsing data plane** (direct high-speed TLS once the server's public key is proven authentic).

---

## Architecture

```text
[Browser (Chrome / Edge / Firefox)]
       │ 1. HTTP CONNECT domain:443
       ▼
[Local TLS Verifying Proxy (127.0.0.1:8080)]
       ├── 2a. Direct Local TLS Handshake ────────► [Target Website :443]
       │       (Extracts Local SPKI SHA-256)
       │
       └── 2b. Multiplexed Tor SOCKS5 Tunnel ─────► [Tor 6-Hop Onion Circuit]
                                                           │
                                                           ▼
                                             [Whisperer Node (.onion:9000)]
                                               ├── 3a. Live TLS via Tor Exit ──► [Target Website :443]
                                               ├── 3b. CT Log Majority Vote ───► [crt.sh Public Logs]
                                               └── 3c. DNS CAA Policy Check ───► [Cloudflare DoH]
                                                           │
       ┌── 4. Quorum Consensus & SPKI Match ◄──────────────┘
       ▼
[Dynamic Leaf Certificate Minting (Local Root CA)]
       │ 5. TLS Termination & Encrypted Byte Relay
       ▼
[Browser Renders Page Safely]
```

### How It Works
1. **Tunnel Interception:** The local proxy (`src/client_proxy.py`) intercepts browser `HTTP CONNECT` requests on `127.0.0.1:8080` and pauses the handshake before any sensitive data leaves the device.
2. **Independent Dual-View Extraction:**
   * **Local View:** The client connects directly to `domain:443` and extracts the **Subject Public Key Info (`SPKI`) SHA-256 hash**.
   * **Remote Tor View:** Simultaneously, the client queries one or more community-hosted `.onion` **Whisperer** nodes (`src/whisperer.py`) over a multiplexed Tor SOCKS5 stream.
3. **Multi-CA Consensus (Whisperer Node):** Each Whisperer performs three parallel checks:
   * **Live Tor Exit TLS Probe:** Fetches the target certificate from an independent global vantage point.
   * **Certificate Transparency (CT) Majority Vote:** Queries `crt.sh` for recent active certificates to verify whether the live issuing CA aligns with historical CT consensus.
   * **DNS CAA Enforcement:** Queries DNS `Type 257` (`CAA`) records over HTTPS to confirm the issuing CA is explicitly authorized by the domain owner.
4. **Quorum Gate & Dynamic Leaf Signing:** `QuorumManager` tallies `SPKI` votes across all configured `.onion` peers in `peers.json`. Only if threshold consensus (`quorum_required`) matches the local `SPKI` hash does the proxy dynamically mint a leaf certificate signed by the user's local Root CA (`setup_ca.py`) and relay traffic. On any mismatch, the connection is dropped (`502 Bad Gateway`).

---

## Key Features
* **CDN-Resilient Public Key Matching (`SPKI`):** Compares cryptographic public key hashes rather than full leaf certificate hashes, eliminating false positives across globally distributed CDNs (Cloudflare, Google, Akamai).
* **Anti-CA-Hijack Detection:** Combines live TLS probes with Certificate Transparency log majority voting and DNS CAA policy verification to detect rogue or compromised CAs.
* **NAT-Friendly Node Hosting (`ED25519-V3`):** Anyone can host a Whisperer node behind a home router or CGNAT without static IPs, domain names, or port forwarding.
* **Request Coalescing & Multiplexing:** Reuses persistent Tor onion circuits across concurrent UUID-tagged requests and deduplicates simultaneous browser sub-resource lookups.
* **Cross-Platform Automation:** Single-command setup scripts (`host.sh` and `client.sh`) supporting Linux, macOS, and Windows (Git Bash).

---

## Repository Structure

```text
cacoon/
├── host.sh               # One-command Whisperer .onion node setup & launcher
├── client.sh             # One-command Local CA installer & TLS proxy launcher
├── peers.json            # Bootstrap list of Whisperer .onion addresses & quorum threshold
├── requirements.txt      # Python dependencies (stem, pysocks, cryptography)
└── src/
    ├── whisperer.py      # Tor v3 hidden service & Multi-CA consensus verifier
    ├── setup_ca.py       # Local Root CA certificate & private key generator
    └── client_proxy.py   # Multiplexed quorum client & local TLS-intercepting proxy
```

---

## Quickstart

### Prerequisites
* **Linux / macOS:** `bash`, `python3`, `tor` (installed automatically by the scripts on Debian/Ubuntu, Fedora, Arch, and Homebrew).
* **Windows:** Git Bash, Python 3.10+, and **Tor Browser** open and connected in the background (exposing SOCKS5 on `9150` and ControlPort on `9151`).

### 1. Host a Whisperer Node
Clone the repository and launch a Whisperer node:
```bash
git clone https://github.com
cd Cacoon
bash ./host.sh
```
On first run, `whisperer.py` generates a persistent `ED25519-V3` private key (`.tor_host_data/whisperer_onion.key`) and prints your permanent `.onion` address:
```text
[+] Permanent Whisperer online at: <56-character-address>.onion:9000
```
*(Note: Whisperers act strictly as Tor onion services and Tor clients—they do **not** run as public Tor exit relays).*

### 2. Configure `peers.json`
Add one or more Whisperer `.onion:port` addresses to `peers.json` and set your desired quorum threshold:
```json
{
  "quorum_required": 1,
  "timeout_seconds": 18,
  "whisperers": [
    "your_56_character_address_here.onion:9000"
  ]
}
```

### 3. Run the Client Verifying Proxy
In a separate terminal, start the local proxy and install your machine-specific local Root CA:
```bash
bash ./client.sh
```
Then launch Chrome or Edge wired to `127.0.0.1:8080` (with `--disable-quic` so HTTP/3 UDP traffic falls back cleanly to TCP `CONNECT`):
```bash
# Chrome (Windows Git Bash)
"/c/Program Files/Google/Chrome/Application/chrome.exe" --proxy-server="http://127.0.0.1:8080" --disable-quic --user-data-dir="C:/temp_cacoon_chrome"

# Edge (Windows Git Bash)
"/c/Program Files (x86)/Microsoft/Edge/Application/msedge.exe" --proxy-server="http://127.0.0.1:8080" --disable-quic --user-data-dir="C:/temp_cacoon_edge"
```
Visit `https://example.com` to confirm quorum verification, or test invalid certificate blocking against `https://badssl.com` and `https://badssl.com`.

---

## Security Model & Known Limitations

| Property | Guarantee / Limitation |
| :--- | :--- |
| **Localized MITM / Rogue ISP CA** | **Protected.** Mismatches between local SPKI keys and Tor Whisperer consensus immediately abort the connection. |
| **Single Compromised Public CA** | **Mitigated.** CT log majority history and DNS CAA checks flag unauthorized or anomalous CAs. |
| **Destination IP / SNI Metadata** | **Not Hidden.** After verification, bulk HTTPS traffic travels directly over the user's ISP connection for low latency. The ISP cannot decrypt page contents, but can still observe visited destination IPs/SNI domains. |
| **First-Visit Handshake Overhead** | **1.5–4s per new domain** due to 6-hop Tor onion routing and external CT log queries; subsequent requests are served from memory cache. |
| **Tor-Hostile CDNs** | Some infrastructure providers actively block or rate-limit Tor exit nodes on port `443`, which can cause live Tor probes to fail on those domains. |

---

## License
MIT License — see `LICENSE` for details.
