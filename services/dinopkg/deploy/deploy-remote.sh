#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <public-ip> [path/to/dinopkg-hub] [path/to/dinopkg-admin] [path/to/dinopkg-sign-oracle]" >&2
  exit 1
fi

HOST="$1"
HUB_BIN="${2:-}"
ADMIN_BIN="${3:-}"
ORACLE_BIN="${4:-}"
SSH_KEY="${DINOPKG_SSH_KEY:-$HOME/.ssh/id_ed25519}"
SSH_PUB="${DINOPKG_SSH_PUB:-${SSH_KEY}.pub}"
SSH_USER="${DINOPKG_SSH_USER:-ubuntu}"
PKI_DIR="${DINOPKG_PKI_DIR:-$HOME/.config/dinoforge/pki}"
CI_SSH_PUB="${DINOPKG_CI_SSH_PUB:-${PKI_DIR}/ci-signer-ed25519.pub}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ ! -f "${SSH_PUB}" ]]; then
  echo "Missing SSH public key at ${SSH_PUB}" >&2
  exit 1
fi

KEY_FP="$(ssh-keygen -lf "${SSH_PUB}" | awk '{print $2}')"
if [[ -z "${KEY_FP}" ]]; then
  echo "Failed to derive SHA256 fingerprint from ${SSH_PUB}" >&2
  exit 1
fi

SSH_OPTS=(-i "${SSH_KEY}" -o BatchMode=yes -o StrictHostKeyChecking=accept-new)

ssh "${SSH_OPTS[@]}" "${SSH_USER}@${HOST}" "rm -rf /tmp/dinopkg-deploy && mkdir -p /tmp/dinopkg-deploy"
scp "${SSH_OPTS[@]}" \
  "${SCRIPT_DIR}/harden-vm.sh" \
  "${SCRIPT_DIR}/ufw-rules.sh" \
  "${SCRIPT_DIR}/dinopkg-hub.service" \
  "${SCRIPT_DIR}/dinoadmin.conf" \
  "${SCRIPT_DIR}/dinoci.conf" \
  "${SCRIPT_DIR}/Caddyfile" \
  "${SCRIPT_DIR}/hub.env.example" \
  "${SSH_USER}@${HOST}:/tmp/dinopkg-deploy/"

if [[ -n "${HUB_BIN}" ]]; then
  scp "${SSH_OPTS[@]}" "${HUB_BIN}" "${SSH_USER}@${HOST}:/tmp/dinopkg-deploy/dinopkg-hub"
  ssh "${SSH_OPTS[@]}" "${SSH_USER}@${HOST}" \
    "sudo install -m 0755 -o root -g root /tmp/dinopkg-deploy/dinopkg-hub /usr/local/bin/dinopkg-hub"
fi

if [[ -n "${ADMIN_BIN}" ]]; then
  scp "${SSH_OPTS[@]}" "${ADMIN_BIN}" "${SSH_USER}@${HOST}:/tmp/dinopkg-deploy/dinopkg-admin"
  ssh "${SSH_OPTS[@]}" "${SSH_USER}@${HOST}" \
    "sudo install -m 0755 -o root -g root /tmp/dinopkg-deploy/dinopkg-admin /usr/local/bin/dinopkg-admin"
fi

if [[ -n "${ORACLE_BIN}" ]]; then
  scp "${SSH_OPTS[@]}" "${ORACLE_BIN}" "${SSH_USER}@${HOST}:/tmp/dinopkg-deploy/dinopkg-sign-oracle"
  ssh "${SSH_OPTS[@]}" "${SSH_USER}@${HOST}" \
    "sudo install -m 0755 -o root -g root /tmp/dinopkg-deploy/dinopkg-sign-oracle /usr/local/bin/dinopkg-sign-oracle"
fi

# Deploy 5-Tier PKI public certs, Tier-3 issuing CA key (dinopkg only),
# Tier 0/1/2 CA keys (dinoci oracle only), and Caddy TLS leaf cert/key
# from outside-repo PKI directory.
# SECURITY: NEVER copy dinoforge-root-ca.key, dinoforge-issuing-ca.key, or dinoforge-tier4-tls-ca.key!
if [[ -d "${PKI_DIR}" ]]; then
  if [[ -f "${PKI_DIR}/dinopkg-hub-fullchain.pem" && -f "${PKI_DIR}/dinopkg-hub.key" ]]; then
    scp "${SSH_OPTS[@]}" \
      "${PKI_DIR}/dinopkg-hub-fullchain.pem" \
      "${PKI_DIR}/dinopkg-hub.key" \
      "${SSH_USER}@${HOST}:/tmp/dinopkg-deploy/"
    ssh "${SSH_OPTS[@]}" "${SSH_USER}@${HOST}" \
      "sudo install -d -m 0755 /etc/caddy && \
       sudo install -m 0644 -o root -g root /tmp/dinopkg-deploy/dinopkg-hub-fullchain.pem /etc/caddy/dinopkg-hub.crt && \
       sudo install -m 0600 -o caddy -g caddy /tmp/dinopkg-deploy/dinopkg-hub.key /etc/caddy/dinopkg-hub.key"
  fi

  PKI_PUBLIC_CERTS=(
    dinoforge-root-ca.crt
    dinoforge-tier0-kernel-ca.crt
    dinoforge-tier1-driver-ca.crt
    dinoforge-tier2-system-ca.crt
    dinoforge-tier3-pkg-ca.crt
    dinoforge-tier4-tls-ca.crt
  )
  ssh "${SSH_OPTS[@]}" "${SSH_USER}@${HOST}" "mkdir -p /tmp/dinopkg-deploy/pki /tmp/dinopkg-deploy/oracle-pki"
  for cert in "${PKI_PUBLIC_CERTS[@]}"; do
    if [[ -f "${PKI_DIR}/${cert}" ]]; then
      scp "${SSH_OPTS[@]}" "${PKI_DIR}/${cert}" "${SSH_USER}@${HOST}:/tmp/dinopkg-deploy/pki/${cert}"
    fi
  done
  if [[ -f "${PKI_DIR}/dinoforge-tier3-pkg-ca.key" ]]; then
    scp "${SSH_OPTS[@]}" "${PKI_DIR}/dinoforge-tier3-pkg-ca.key" "${SSH_USER}@${HOST}:/tmp/dinopkg-deploy/pki/dinoforge-tier3-pkg-ca.key"
  fi

  if [[ -f "${PKI_DIR}/dinoforge-root-ca.crt" ]]; then
    scp "${SSH_OPTS[@]}" "${PKI_DIR}/dinoforge-root-ca.crt" "${SSH_USER}@${HOST}:/tmp/dinopkg-deploy/oracle-pki/dinoforge-root-ca.crt"
  fi
  for tier_ca in dinoforge-tier0-kernel-ca dinoforge-tier1-driver-ca dinoforge-tier2-system-ca; do
    if [[ -f "${PKI_DIR}/${tier_ca}.crt" ]]; then
      scp "${SSH_OPTS[@]}" "${PKI_DIR}/${tier_ca}.crt" "${SSH_USER}@${HOST}:/tmp/dinopkg-deploy/oracle-pki/${tier_ca}.crt"
    fi
    if [[ -f "${PKI_DIR}/${tier_ca}.key" ]]; then
      scp "${SSH_OPTS[@]}" "${PKI_DIR}/${tier_ca}.key" "${SSH_USER}@${HOST}:/tmp/dinopkg-deploy/oracle-pki/${tier_ca}.key"
    fi
  done
fi

ssh "${SSH_OPTS[@]}" "${SSH_USER}@${HOST}" \
  "sudo bash /tmp/dinopkg-deploy/harden-vm.sh && rm -rf /tmp/dinopkg-deploy"

# Dynamically install the caller's public key into ~dinoadmin/.ssh/authorized_keys
# with environment="DINOADMIN_KEY_FP=<sha256_fp>" (never committed to git).
PUB_LINE="$(tr -d '\r\n' < "${SSH_PUB}")"
AUTH_ENTRY="environment=\"DINOADMIN_KEY_FP=${KEY_FP}\",no-port-forwarding,no-X11-forwarding,no-agent-forwarding ${PUB_LINE}"
printf '%s\n' "${AUTH_ENTRY}" | ssh "${SSH_OPTS[@]}" "${SSH_USER}@${HOST}" \
  "sudo tee /var/lib/dinoadmin/.ssh/authorized_keys >/dev/null && sudo chown dinoadmin:dinoadmin /var/lib/dinoadmin/.ssh/authorized_keys && sudo chmod 0600 /var/lib/dinoadmin/.ssh/authorized_keys"

# Dynamically install ONLY the CI signer pubkey into ~dinoci/.ssh/authorized_keys
# with environment="DINOCI_KEY_FP=<sha256_fp>" (never committed to git).
if [[ -f "${CI_SSH_PUB}" ]]; then
  CI_FP="$(ssh-keygen -lf "${CI_SSH_PUB}" | awk '{print $2}')"
  if [[ -z "${CI_FP}" ]]; then
    echo "Failed to derive SHA256 fingerprint from ${CI_SSH_PUB}" >&2
    exit 1
  fi
  CI_PUB_LINE="$(tr -d '\r\n' < "${CI_SSH_PUB}")"
  CI_AUTH_ENTRY="environment=\"DINOCI_KEY_FP=${CI_FP}\",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty ${CI_PUB_LINE}"
  printf '%s\n' "${CI_AUTH_ENTRY}" | ssh "${SSH_OPTS[@]}" "${SSH_USER}@${HOST}" \
    "sudo tee /var/lib/dinoci/.ssh/authorized_keys >/dev/null && sudo chown dinoci:dinoci /var/lib/dinoci/.ssh/authorized_keys && sudo chmod 0600 /var/lib/dinoci/.ssh/authorized_keys"
fi
