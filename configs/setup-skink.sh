#!/usr/bin/env bash
set -euo pipefail

CONFIG_DIR="/etc/skink"
KEYS_DIR="${CONFIG_DIR}/keys"
DATA_DIR="/var/lib/skink"
LOG_DIR="/var/log/skink"
RUN_USER="nobody"
RUN_GROUP="nogroup" # "nobody" on Alpine/RedHat

echo "[*] Creating directories..."
sudo mkdir -p "${KEYS_DIR}" "${DATA_DIR}" "${LOG_DIR}"

if ! command -v skink &>/dev/null; then
	echo "[!] 'skink' binary not found in PATH. Please install it first."
	exit 1
fi

echo "[*] Generating Noise keypair..."
if [ ! -f "${KEYS_DIR}/noise.key" ]; then
	# noise-keygen prints to stdout — redirect to file
	sudo skink noise-keygen >"${KEYS_DIR}/noise.key"
	sudo chmod 600 "${KEYS_DIR}/noise.key"
	echo "[+] Noise keypair created."
else
	echo "[*] Noise keypair already exists. Skipping."
fi

echo "[*] Writing client tunnel configuration..."
sudo tee "${CONFIG_DIR}/skink-client.yaml" >/dev/null <<'EOF'
# Skink tunnel client — valid ConfigFile YAML (src/tunnel/config.go)
server: "relay-a.lab.local:9090,relay-b.lab.local:9090,relay-c.lab.local:9090"
type: socks5
private: true
heartbeat_interval: 30
heartbeat_jitter: 0.6
socks5_port: 1080
tls: true
tls_skip_verify: false
routes:
  - "10.0.0.0/8"
  - "172.16.0.0/12"
  - "192.168.0.0/16"
  - "*.lab.local"
bypass_routes:
  - "0.0.0.0/0"
EOF
echo "[+] Client config written."

# Permissions
echo "[*] Adjusting permissions..."
sudo chown -R root:root "${CONFIG_DIR}"
sudo chown -R "${RUN_USER}:${RUN_GROUP}" "${DATA_DIR}"
sudo chown -R "${RUN_USER}:${RUN_GROUP}" "${LOG_DIR}"
sudo chmod 700 "${KEYS_DIR}"
sudo chmod 600 "${CONFIG_DIR}"/skink-client.yaml

echo "[+] Setup completed."
