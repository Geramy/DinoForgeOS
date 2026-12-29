#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "ufw-rules.sh must run as root" >&2
  exit 1
fi

ufw default deny incoming
ufw default allow outgoing
ufw allow 22/tcp comment 'SSH'
ufw allow 80/tcp comment 'dinopkg-hub HTTP'
ufw allow 443/tcp comment 'dinopkg-hub HTTPS'
ufw allow 8080/tcp comment 'dinopkg-hub direct HTTP'
ufw --force enable
ufw status verbose
