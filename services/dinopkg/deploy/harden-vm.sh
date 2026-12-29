#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "harden-vm.sh must run as root" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export DEBIAN_FRONTEND=noninteractive

echo "[1/9] Installing system prerequisites..."
apt-get update -y
apt-get install -y --no-install-recommends \
  ca-certificates \
  curl \
  jq \
  libsqlite3-dev \
  libzstd-dev \
  openssl \
  sqlite3 \
  ufw \
  unattended-upgrades \
  zstd

if ! command -v caddy >/dev/null 2>&1; then
  if ! apt-get install -y --no-install-recommends caddy; then
    apt-get install -y --no-install-recommends debian-keyring debian-archive-keyring apt-transport-https
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > /etc/apt/sources.list.d/caddy-stable.list
    apt-get update -y
    apt-get install -y --no-install-recommends caddy
  fi
fi

echo "[2/9] Creating unprivileged dinopkg system user and directories..."
if ! id -u dinopkg >/dev/null 2>&1; then
  useradd \
    --system \
    --user-group \
    --home-dir /var/lib/dinopkg-hub \
    --shell /usr/sbin/nologin \
    dinopkg
fi

# Group-writable setgid data dir so dinoadmin & dinoci (in group dinopkg) can access SQLite WAL DB.
install -d -m 2770 -o dinopkg -g dinopkg /var/lib/dinopkg-hub
install -d -m 2770 -o dinopkg -g dinopkg /var/lib/dinopkg-hub/packages
install -d -m 2770 -o dinopkg -g dinopkg /var/lib/dinopkg-hub/deltas
for dbfile in /var/lib/dinopkg-hub/dinopkg-hub.db /var/lib/dinopkg-hub/dinopkg-hub.db-wal /var/lib/dinopkg-hub/dinopkg-hub.db-shm; do
  if [[ -e "${dbfile}" ]]; then
    chown dinopkg:dinopkg "${dbfile}"
    chmod 0660 "${dbfile}"
  fi
done

install -d -m 0700 -o dinopkg -g dinopkg /etc/dinopkg-hub
install -d -m 0700 -o dinopkg -g dinopkg /etc/dinopkg-hub/pki

if [[ -d "${SCRIPT_DIR}/pki" ]]; then
  for cert in \
    dinoforge-root-ca.crt \
    dinoforge-tier0-kernel-ca.crt \
    dinoforge-tier1-driver-ca.crt \
    dinoforge-tier2-system-ca.crt \
    dinoforge-tier3-pkg-ca.crt \
    dinoforge-tier4-tls-ca.crt; do
    if [[ -f "${SCRIPT_DIR}/pki/${cert}" ]]; then
      install -m 0640 -o dinopkg -g dinopkg "${SCRIPT_DIR}/pki/${cert}" "/etc/dinopkg-hub/pki/${cert}"
    fi
  done
  if [[ -f "${SCRIPT_DIR}/pki/dinoforge-tier3-pkg-ca.key" ]]; then
    install -m 0600 -o dinopkg -g dinopkg "${SCRIPT_DIR}/pki/dinoforge-tier3-pkg-ca.key" "/etc/dinopkg-hub/pki/dinoforge-tier3-pkg-ca.key"
  fi
fi

echo "[3/9] Creating locked dinoadmin SSH-TUI operator user..."
if ! id -u dinoadmin >/dev/null 2>&1; then
  useradd \
    --system \
    --create-home \
    --home-dir /var/lib/dinoadmin \
    --shell /bin/sh \
    --groups dinopkg \
    dinoadmin
fi
passwd -l dinoadmin >/dev/null 2>&1 || true
usermod -aG dinopkg dinoadmin
install -d -m 0700 -o dinoadmin -g dinoadmin /var/lib/dinoadmin
install -d -m 0700 -o dinoadmin -g dinoadmin /var/lib/dinoadmin/.ssh
if [[ ! -f /var/lib/dinoadmin/.ssh/authorized_keys ]]; then
  install -m 0600 -o dinoadmin -g dinoadmin /dev/null /var/lib/dinoadmin/.ssh/authorized_keys
fi

echo "[4/9] Creating locked dinoci SSH Signing Oracle user and isolated Tier 0/1/2 PKI dir..."
if ! id -u dinoci >/dev/null 2>&1; then
  useradd \
    --system \
    --create-home \
    --home-dir /var/lib/dinoci \
    --shell /bin/sh \
    --groups dinopkg \
    dinoci
fi
passwd -l dinoci >/dev/null 2>&1 || true
usermod -aG dinopkg dinoci
install -d -m 0700 -o dinoci -g dinoci /var/lib/dinoci
install -d -m 0700 -o dinoci -g dinoci /var/lib/dinoci/.ssh
if [[ ! -f /var/lib/dinoci/.ssh/authorized_keys ]]; then
  install -m 0600 -o dinoci -g dinoci /dev/null /var/lib/dinoci/.ssh/authorized_keys
fi

install -d -m 0700 -o dinoci -g dinoci /etc/dinopkg-oracle
install -d -m 0700 -o dinoci -g dinoci /etc/dinopkg-oracle/pki
if [[ -d "${SCRIPT_DIR}/oracle-pki" ]]; then
  if [[ -f "${SCRIPT_DIR}/oracle-pki/dinoforge-root-ca.crt" ]]; then
    install -m 0644 -o dinoci -g dinoci "${SCRIPT_DIR}/oracle-pki/dinoforge-root-ca.crt" "/etc/dinopkg-oracle/pki/dinoforge-root-ca.crt"
  fi
  for tier_ca in dinoforge-tier0-kernel-ca dinoforge-tier1-driver-ca dinoforge-tier2-system-ca; do
    if [[ -f "${SCRIPT_DIR}/oracle-pki/${tier_ca}.crt" ]]; then
      install -m 0640 -o dinoci -g dinoci "${SCRIPT_DIR}/oracle-pki/${tier_ca}.crt" "/etc/dinopkg-oracle/pki/${tier_ca}.crt"
    fi
    if [[ -f "${SCRIPT_DIR}/oracle-pki/${tier_ca}.key" ]]; then
      install -m 0600 -o dinoci -g dinoci "${SCRIPT_DIR}/oracle-pki/${tier_ca}.key" "/etc/dinopkg-oracle/pki/${tier_ca}.key"
    fi
  done
fi

echo "[5/9] Provisioning Ed25519 registry signing key and environment config..."
if [[ ! -f /etc/dinopkg-hub/registry.ed25519.key ]]; then
  (
    umask 077
    openssl rand -out /etc/dinopkg-hub/registry.ed25519.key 32
  )
fi
chown dinopkg:dinopkg /etc/dinopkg-hub/registry.ed25519.key
chmod 0600 /etc/dinopkg-hub/registry.ed25519.key

if [[ ! -f /var/lib/dinopkg-hub/registry.key ]]; then
  (
    umask 077
    od -An -tx1 -v /etc/dinopkg-hub/registry.ed25519.key | tr -d ' \n' > /var/lib/dinopkg-hub/registry.key
  )
fi
chown dinopkg:dinopkg /var/lib/dinopkg-hub/registry.key
chmod 0600 /var/lib/dinopkg-hub/registry.key

if [[ ! -f /etc/dinopkg-hub/hub.env ]] || grep -q '^DINOPKG_HUB_DB_PATH=' /etc/dinopkg-hub/hub.env || ! grep -q '^DINOPKG_HUB_PKI_DIR=' /etc/dinopkg-hub/hub.env; then
  install -m 0600 -o dinopkg -g dinopkg "${SCRIPT_DIR}/hub.env.example" /etc/dinopkg-hub/hub.env
fi

echo "[6/9] Installing systemd unit for dinopkg-hub..."
install -m 0644 -o root -g root "${SCRIPT_DIR}/dinopkg-hub.service" /etc/systemd/system/dinopkg-hub.service
systemctl daemon-reload
systemctl enable dinopkg-hub.service
if [[ -x /usr/local/bin/dinopkg-hub ]]; then
  systemctl restart dinopkg-hub.service
fi

echo "[7/9] Configuring Caddy reverse proxy (:80 -> 127.0.0.1:8080, :443 TLS ready)..."
if [[ ! -f /etc/caddy/dinopkg-hub.crt || ! -f /etc/caddy/dinopkg-hub.key ]]; then
  PUBLIC_IP_DETECTED="$(curl -fsS --max-time 3 https://api.ipify.org 2>/dev/null || ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}' || echo "127.0.0.1")"
  SAN_ENTRIES="DNS:localhost,IP:127.0.0.1"
  if [[ "${PUBLIC_IP_DETECTED}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ && "${PUBLIC_IP_DETECTED}" != "127.0.0.1" ]]; then
    SAN_ENTRIES="${SAN_ENTRIES},IP:${PUBLIC_IP_DETECTED},DNS:${PUBLIC_IP_DETECTED}.nip.io"
  fi
  (
    umask 077
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
      -nodes -days 3650 \
      -keyout /etc/caddy/dinopkg-hub.key \
      -out /etc/caddy/dinopkg-hub.crt \
      -subj "/CN=dinopkg-hub" \
      -addext "subjectAltName=${SAN_ENTRIES}" >/dev/null 2>&1
  )
  chown caddy:caddy /etc/caddy/dinopkg-hub.key
  chown root:root /etc/caddy/dinopkg-hub.crt
  chmod 0600 /etc/caddy/dinopkg-hub.key
  chmod 0644 /etc/caddy/dinopkg-hub.crt
fi
install -m 0644 -o root -g root "${SCRIPT_DIR}/Caddyfile" /etc/caddy/Caddyfile
caddy validate --config /etc/caddy/Caddyfile
systemctl enable caddy
systemctl restart caddy

echo "[8/9] Hardening SSH daemon, dinoadmin + dinoci ForceCommand, and unattended security upgrades..."
cat >/etc/ssh/sshd_config.d/99-dinopkg-hardening.conf <<'EOF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
PubkeyAuthentication yes
X11Forwarding no
AllowAgentForwarding no
MaxAuthTries 4
ExposeAuthInfo yes
PermitUserEnvironment DINOADMIN_KEY_FP,DINOCI_KEY_FP
EOF

install -m 0644 -o root -g root "${SCRIPT_DIR}/dinoadmin.conf" /etc/ssh/sshd_config.d/dinoadmin.conf
install -m 0644 -o root -g root "${SCRIPT_DIR}/dinoci.conf" /etc/ssh/sshd_config.d/dinoci.conf

sshd -t
systemctl reload ssh || systemctl reload sshd

dpkg-reconfigure -f noninteractive unattended-upgrades || true

echo "[9/9] Applying UFW firewall rules..."
bash "${SCRIPT_DIR}/ufw-rules.sh"

echo "Hardening complete."
