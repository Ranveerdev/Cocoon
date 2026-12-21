#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="$APP_DIR/.tor_host_data"
OS_TYPE="$(uname -s)"

echo "=========================================="
echo "   Cacoon Decentralized CA - Host Node    "
echo "=========================================="

# --- WINDOWS (Git Bash / MSYS2) ---
if [[ "$OS_TYPE" == MINGW* || "$OS_TYPE" == MSYS* || "$OS_TYPE" == CYGWIN* ]]; then
    echo "[*] Detected Windows (Git Bash)."
    PYTHON_BIN="python"
    if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
        echo "[!] Python not found in PATH. Please install Python 3."
        exit 1
    fi

    if [[ ! -d "$APP_DIR/.venv" ]]; then
        echo "[*] Creating Python virtual environment..."
        "$PYTHON_BIN" -m venv "$APP_DIR/.venv"
    fi
    source "$APP_DIR/.venv/Scripts/activate"
    pip install -q --upgrade pip
    pip install -q -r "$APP_DIR/requirements.txt"

    echo "[*] Ensure Tor Browser is open and connected in the background (ports 9150/9151)..."
    python "$APP_DIR/src/whisperer.py" --socks-port 9150 --control-port 9151
    exit 0
fi

# --- LINUX / MACOS ---
TORRC="$DATA_DIR/torrc"

if ! command -v tor >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
    echo "[*] Installing Tor and Python3..."
    if command -v apt-get >/dev/null 2>&1; then
        sudo apt-get update && sudo apt-get install -y tor python3 python3-venv python3-pip
    elif command -v dnf >/dev/null 2>&1; then
        sudo dnf install -y tor python3 python3-pip
    elif command -v pacman >/dev/null 2>&1; then
        sudo pacman -Sy --noconfirm tor python python-pip
    elif command -v brew >/dev/null 2>&1; then
        brew install tor python
    else
        echo "[!] Please install 'tor' and 'python3' manually and re-run."
        exit 1
    fi
fi

if [[ ! -d "$APP_DIR/.venv" ]]; then
    echo "[*] Creating Python virtual environment..."
    python3 -m venv "$APP_DIR/.venv"
fi
source "$APP_DIR/.venv/bin/activate"
pip install -q --upgrade pip
pip install -q -r "$APP_DIR/requirements.txt"

mkdir -p "$DATA_DIR"
cat > "$TORRC" <<EOF
SOCKSPort 9050
ControlPort 9051
CookieAuthentication 1
DataDirectory $DATA_DIR/tor_db
ExitRelay 0
BridgeRelay 0
EOF

echo "[*] Starting background Tor daemon..."
tor -f "$TORRC" > "$DATA_DIR/tor.log" 2>&1 &
TOR_PID=$!
trap "kill $TOR_PID 2>/dev/null || true" EXIT

until grep -q "Bootstrapped 100%" "$DATA_DIR/tor.log" 2>/dev/null; do
    sleep 1
done
echo "[+] Tor daemon bootstrapped 100%."

echo "[*] Starting Whisperer node..."
python3 "$APP_DIR/src/whisperer.py" --socks-port 9050 --control-port 9051
