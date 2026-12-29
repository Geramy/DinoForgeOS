#!/usr/bin/env bash
set -euo pipefail

ENV_FILE="${NEXTIFYNOW_ENV_FILE:-$HOME/.config/dinoforge/nextifynow.env}"
VM_NAME="${DINOPKG_VM_NAME:-dinopkg-hub-us-west-1}"
VM_SIZE="${DINOPKG_VM_SIZE:-sm1.s2-4}"
VM_IMAGE="${DINOPKG_VM_IMAGE:-ubuntu-24.04}"
VM_REGION="${DINOPKG_VM_REGION:-us-west-1}"
SSH_KEY_NAME="${DINOPKG_SSH_KEY_NAME:-gloveless-jqluv.com}"
SG_NAME="${DINOPKG_SG_NAME:-dinopkg-hub}"

if [[ ! -f "${ENV_FILE}" ]]; then
  echo "Missing credentials file: ${ENV_FILE}" >&2
  exit 1
fi

set -a
# shellcheck disable=SC1090
source "${ENV_FILE}"
set +a

: "${NEXTIFYNOW_API_BASE:?NEXTIFYNOW_API_BASE must be set}"
: "${NEXTIFYNOW_API_TOKEN:?NEXTIFYNOW_API_TOKEN must be set}"

api_get() {
  curl -fsS -H "Authorization: Bearer ${NEXTIFYNOW_API_TOKEN}" "${NEXTIFYNOW_API_BASE}$1"
}

api_post() {
  curl -fsS -X POST \
    -H "Authorization: Bearer ${NEXTIFYNOW_API_TOKEN}" \
    -H "Content-Type: application/json" \
    "${NEXTIFYNOW_API_BASE}$1" \
    -d "$2"
}

SSH_KEY_ID="$(api_get "/ssh-keys" | python3 -c '
import json, sys
target = sys.argv[1]
for k in json.load(sys.stdin).get("items", []):
    if k.get("name") == target:
        print(k["id"])
        break
' "${SSH_KEY_NAME}")"

if [[ -z "${SSH_KEY_ID}" ]]; then
  echo "SSH key '${SSH_KEY_NAME}' not found in NextifyNow account" >&2
  exit 1
fi

DEFAULT_SG_ID="$(api_get "/security-groups" | python3 -c '
import json, sys
for sg in json.load(sys.stdin).get("items", []):
    if sg.get("is_default") or sg.get("name") == "default":
        print(sg["id"])
        break
')"

HUB_SG_ID="$(api_get "/security-groups" | python3 -c '
import json, sys
target = sys.argv[1]
for sg in json.load(sys.stdin).get("items", []):
    if sg.get("name") == target:
        print(sg["id"])
        break
' "${SG_NAME}")"

if [[ -z "${HUB_SG_ID}" ]]; then
  HUB_SG_PAYLOAD="$(cat <<EOF
{
  "name": "${SG_NAME}",
  "description": "Public HTTP/HTTPS and dinopkg-hub ingress for DinoForgeOS package registry",
  "rules": [
    {"direction": "in", "protocol": "tcp", "port_from": 80, "port_to": 80, "cidr": "0.0.0.0/0", "description": "HTTP ingress"},
    {"direction": "in", "protocol": "tcp", "port_from": 443, "port_to": 443, "cidr": "0.0.0.0/0", "description": "HTTPS ingress"},
    {"direction": "in", "protocol": "tcp", "port_from": 8080, "port_to": 8080, "cidr": "0.0.0.0/0", "description": "dinopkg-hub direct HTTP ingress"},
    {"direction": "in", "protocol": "tcp", "port_from": 80, "port_to": 80, "cidr": "::/0", "description": "HTTP ingress (IPv6)"},
    {"direction": "in", "protocol": "tcp", "port_from": 443, "port_to": 443, "cidr": "::/0", "description": "HTTPS ingress (IPv6)"},
    {"direction": "in", "protocol": "tcp", "port_from": 8080, "port_to": 8080, "cidr": "::/0", "description": "dinopkg-hub direct HTTP ingress (IPv6)"}
  ]
}
EOF
)"
  HUB_SG_ID="$(api_post "/security-groups" "${HUB_SG_PAYLOAD}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
fi

EXISTING_ID="$(api_get "/instances" | python3 -c '
import json, sys
target = sys.argv[1]
for inst in json.load(sys.stdin).get("items", []):
    if inst.get("name") == target:
        print(inst["id"])
        break
' "${VM_NAME}")"

if [[ -z "${EXISTING_ID}" ]]; then
  CREATE_PAYLOAD="$(cat <<EOF
{
  "name": "${VM_NAME}",
  "machine_type": "${VM_SIZE}",
  "image": "${VM_IMAGE}",
  "region": "${VM_REGION}",
  "ssh_key_ids": ["${SSH_KEY_ID}"],
  "security_group_ids": ["${DEFAULT_SG_ID}", "${HUB_SG_ID}"],
  "labels": {"project": "dinoforgeos", "service": "dinopkg-hub"}
}
EOF
)"
  VM_ID="$(api_post "/instances" "${CREATE_PAYLOAD}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
else
  VM_ID="${EXISTING_ID}"
fi

for _ in $(seq 1 40); do
  INFO="$(api_get "/instances/${VM_ID}")"
  PUB_IP="$(printf '%s' "${INFO}" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("public_ip") or "")')"
  if [[ -n "${PUB_IP}" ]]; then
    printf '%s' "${INFO}" | python3 -c '
import json, sys
d = json.load(sys.stdin)
print(f"VM_ID={d[\"id\"]}")
print(f"VM_NAME={d[\"name\"]}")
print(f"REGION={d[\"region\"]}")
print(f"PUBLIC_IP={d.get(\"public_ip\")}")
print(f"PUBLIC_IP6={d.get(\"public_ip6_address\")}")
print(f"PRIVATE_IP={d.get(\"private_ip\")}")
print(f"STATUS={d.get(\"status\")}")
'
    exit 0
  fi
  sleep 3
done

echo "Timed out waiting for public IP on instance ${VM_ID}" >&2
exit 1
