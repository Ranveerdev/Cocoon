#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="$APP_DIR/.tor_client_data"
CA_CERT="$DATA_DIR/whisperer_ca.crt"
CA_KEY="$DATA_DIR/whisperer_ca.key"
OS_TYPE="$(uname -s)"

echo "=========================================="
echo "  Cacoon Decentralized CA - Client Mode   "
echo "=========================================="

mkdir -p "$DATA_DIR"

# --- WINDOWS (Git Bash / MSYS2) ---
if [[ "$OS_TYPE" == MINGW* || "$OS_TYPE" == MSYS* || "$OS_TYPE" == CYGWIN* ]]; then
    echo "[*] Detected Windows (Git Bash)."
    if [[ ! -d "$APP_DIR/.venv" ]]; then
        python -m venv "$APP_DIR/.venv"
    fi
    source "$APP_DIR/.venv/Scripts/activate"
    pip install -q -r "$APP_DIR/requirements.txt"

    if [[ ! -f "$CA_CERT" ]]; then
        echo "[*] Generating local Verifier Root CA..."
        python "$APP_DIR/src/setup_ca.py" --cert "$CA_CERT" --key "$CA_KEY"
        WIN_CA_CERT=$(cygpath -w "$CA_CERT")
        echo "[*] Installing Root CA into Windows User Trust Store..."
        certutil.exe -user -addstore -f "Root" "$WIN_CA_CERT" >/dev/null
        echo "[+] Local Root CA installed."
    fi

    echo "[*] Ensure Tor Browser is open and connected in the background (port 9150)..."
    echo "[*] Launch Chrome with: chrome.exe --proxy-server=http://127.0.0.1:8080"
    python "$APP_DIR/src/client_proxy.py" \
        --socks-port 9150 \
        --peers "$APP_DIR/peers.json" \
        --ca-cert "$CA_CERT" \
        --ca-key "$CA_KEY"
    exit 0
fi

# --- LINUX / MACOS ---
TORRC="$DATA_DIR/torrc"

if command -v apt-get >/dev/null 2>&1; then
    sudo apt-get update -qq
    sudo apt-get install -y -qq tor python3 python3-venv libnss3-tools
elif command -v dnf >/dev/null 2>&1; then
    sudo dnf install -y -q tor python3 nss-tools
elif command -v pacman >/dev/null 2>&1; then
    sudo pacman -Sy --noconfirm tor python nss
fi

if [[ ! -d "$APP_DIR/.venv" ]]; then
    python3 -m venv "$APP_DIR/.venv"
fi
source "$APP_DIR/.venv/bin/activate"
pip install -q -r "$APP_DIR/requirements.txt"

if [[ ! -f "$CA_CERT" ]]; then
    echo "[*] Generating local Verifier Root CA..."
    python3 "$APP_DIR/src/setup_ca.py" --cert "$CA_CERT" --key "$CA_KEY"

    echo "[*] Installing Root CA into OS trust store..."
    if command -v update-ca-certificates >/dev/null 2>&1; then
        sudo cp "$CA_CERT" /usr/local/share/ca-certificates/cacoon-verifier-ca.crt
        sudo update-ca-certificates >/dev/null
    elif command -v update-ca-trust >/dev/null 2>&1; then
        sudo cp "$CA_CERT" /etc/pki/ca-trust/source/anchors/cacoon-verifier-ca.crt
        sudo update-ca-trust extract
    fi

    if command -v certutil >/dev/null 2>&1; then
        for certDB in $(find "$HOME" -name "cert9.db" 2>/dev/null); do
            certDir=$(dirname "$certDB")
            certutil -A -n "Cacoon Decentralized CA" -t "C,," -i "$CA_CERT" -d sql:"$certDir" 2>/dev/null || true
        done
    fi
    echo "[+] Local Root CA installed."
fi

cat > "$TORRC" <<EOF
SOCKSPort 9052
DataDirectory $DATA_DIR/tor_db
ExitRelay 0
EOF

echo "[*] Connecting to Tor network..."
tor -f "$TORRC" > "$DATA_DIR/tor.log" 2>&1 &
TOR_PID=$!

cleanup() {
    echo -e "\n[*] Shutting down Cacoon Client and restoring proxy settings..."
    if command -v gsettings >/dev/null 2>&1; then
        gsettings set org.gnome.system.proxy mode 'none' 2>/dev/null || true
    fi
    kill "$TOR_PID" 2>/dev/null || true
}
trap cleanup EXIT

until grep -q "Bootstrapped 100%" "$DATA_DIR/tor.log" 2>/dev/null; do
    sleep 1
done

if command -v gsettings >/dev/null 2>&1; then
    gsettings set org.gnome.system.proxy mode 'manual'
    gsettings set org.gnome.system.proxy.https host '127.0.0.1'
    gsettings set org.gnome.system.proxy.https port 8080
    echo "[+] System HTTPS proxy automatically set to 127.0.0.1:8080."
    echo "[+] Open Chrome/Firefox and browse normally!"
else
    echo "[i] Launch browser with: google-chrome --proxy-server=http://127.0.0.1:8080"
fi

python3 "$APP_DIR/src/client_proxy.py" \
    --socks-port 9052 \
    --peers "$APP_DIR/peers.json" \
    --ca-cert "$CA_CERT" \
    --ca-key "$CA_KEY"
