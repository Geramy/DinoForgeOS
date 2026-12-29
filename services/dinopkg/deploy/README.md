# `dinopkg-hub` Cloud Deployment (`us-west-1`)

Deployment scaffolding and hardening automation for the DinoForgeOS package registry (`dinopkg-hub`), SSH-native TUI admin console (`dinopkg-admin`), and Remote SSH Signing Oracle (`dinopkg-sign-oracle`) on NextifyNow Cloud.

## Provisioned Infrastructure

- **VM Name:** `dinopkg-hub-us-west-1`
- **Machine Type:** `sm1.s2-4` (2 vCPU, 4 GiB RAM, 80 GiB disk)
- **Image:** `ubuntu-24.04` (x86_64)
- **Region:** `us-west-1`
- **SSH Key:** `gloveless-jqluv.com`
- **Cloud Security Groups:** `default` (SSH 22 + outbound) + `dinopkg-hub` (inbound TCP `80`, `443`, `8080` IPv4/IPv6)

## Host Hardening, Privilege Isolation & 5-Tier PKI Layout

- **Registry System User (`dinopkg`):** `--system`, `/usr/sbin/nologin`
  - Owns `/etc/dinopkg-hub` (`0700`, `dinopkg:dinopkg`):
    - `/etc/dinopkg-hub/registry.ed25519.key` (`0600`) — 32-byte OS-CSPRNG Ed25519 seed
    - `/etc/dinopkg-hub/hub.env` (`0600`) — runtime environment variables (`DINOPKG_HUB_PKI_DIR=/etc/dinopkg-hub/pki`)
    - `/etc/dinopkg-hub/pki/` (`0700`) — 5-Tier PKI public CA certs (`dinoforge-root-ca.crt`, `dinoforge-tier{0,1,2,3,4}-*-ca.crt`, `0640`) + Tier-3 issuing CA key ONLY (`dinoforge-tier3-pkg-ca.key`, `0600`).
  - Owns `/var/lib/dinopkg-hub` (`2770`, `dinopkg:dinopkg`):
    - `/var/lib/dinopkg-hub/dinopkg-hub.db` (`0660`, `dinopkg:dinopkg`, SQLite WAL)
    - `/var/lib/dinopkg-hub/registry.key` (`0600`, `dinopkg:dinopkg`, hex Ed25519 seed)
    - `/var/lib/dinopkg-hub/packages` & `/var/lib/dinopkg-hub/deltas`
- **Admin TUI Operator User (`dinoadmin`):** locked password, supplementary group `dinopkg`, zero shell escape
  - `dinoadmin.conf` enforces `Match User dinoadmin`:
    - `ForceCommand /usr/local/bin/dinopkg-admin --db /var/lib/dinopkg-hub/dinopkg-hub.db --audit-fp "${DINOADMIN_KEY_FP:-}"`
    - `AllowTcpForwarding no`, `X11Forwarding no`, `AllowAgentForwarding no`, `PermitTTY yes`, `PasswordAuthentication no`, `PermitUserRC no`
  - `/var/lib/dinoadmin/.ssh/authorized_keys` populated dynamically at deploy time from `~/.ssh/id_ed25519.pub` with `environment="DINOADMIN_KEY_FP=<sha256_fp>"`.
  - Cannot read `/etc/dinopkg-hub` (`0700 dinopkg:dinopkg`) or `/etc/dinopkg-oracle` (`0700 dinoci:dinoci`).
- **Remote SSH Signing Oracle User (`dinoci`):** locked password, supplementary group `dinopkg`, zero shell escape, zero TTY
  - `dinoci.conf` enforces `Match User dinoci`:
    - `ForceCommand /usr/local/bin/dinopkg-sign-oracle --db /var/lib/dinopkg-hub/dinopkg-hub.db --pki-dir /etc/dinopkg-oracle/pki --ssh-fp "${DINOCI_KEY_FP:-}"`
    - `AllowTcpForwarding no`, `X11Forwarding no`, `AllowAgentForwarding no`, `PermitTTY no`, `PasswordAuthentication no`, `PermitUserRC no`
  - Owns `/etc/dinopkg-oracle/pki` (`0700`, `dinoci:dinoci`) holding `dinoforge-root-ca.crt` (`0644`) + `dinoforge-tier{0-kernel,1-driver,2-system}-ca.{crt,key}` (`0640`/`0600`).
  - Cannot read `/etc/dinopkg-hub/pki/dinoforge-tier3-pkg-ca.key` or `/var/lib/dinopkg-hub/registry.key` (`0600 dinopkg:dinopkg`).
  - `/var/lib/dinoci/.ssh/authorized_keys` populated dynamically at deploy time from `$HOME/.config/dinoforge/pki/ci-signer-ed25519.pub` with `environment="DINOCI_KEY_FP=<sha256_fp>"`.
- **Offline Keys (NEVER copied to VM or committed to git):**
  - `dinoforge-root-ca.key`, `dinoforge-issuing-ca.key`, `dinoforge-tier4-tls-ca.key` stay 100% offline on the operator host.
- **Reverse Proxy:** Caddy listening on `:80` (immediate `http://<PUBLIC_IP>/v1/...` access) and `:443` (`/etc/caddy/dinopkg-hub.crt` fullchain + `dinopkg-hub.key` `0600 caddy:caddy` chained to `DinoForgeOS Root CA`), proxying to `127.0.0.1:8080`.
- **Host Firewall:** UFW denying inbound by default and allowing `22/tcp`, `80/tcp`, `443/tcp`, and `8080/tcp`.
- **Systemd Unit:** `/etc/systemd/system/dinopkg-hub.service` with `NoNewPrivileges`, `ProtectSystem=strict`, `MemoryDenyWriteExecute`, `UMask=0007`, and capability dropping (`dinopkg-hub` executes the full 6-gate `dinopkg-verifier` pipeline by default, with `TransparencyLog` hydrated from SQLite `merkle_log`).

## Scripts & Files

- `provision-vm.sh` — Idempotently provisions the `dinopkg-hub` security group and `dinopkg-hub-us-west-1` VM using `~/.config/dinoforge/nextifynow.env` (never checked into git).
- `harden-vm.sh` — Installs packages, creates `dinopkg`, `dinoadmin`, and `dinoci` users/paths/keys, configures Caddy + systemd + `sshd_config.d/{99-dinopkg-hardening,dinoadmin,dinoci}.conf`, and enables UFW.
- `ufw-rules.sh` — Applies UFW inbound/outbound rules.
- `deploy-remote.sh` — Copies deployment artifacts, PKI certs/keys (excluding offline Root/Tier-4 keys), and compiled `dinopkg-hub`, `dinopkg-admin`, and `dinopkg-sign-oracle` binaries to the VM, runs `harden-vm.sh`, and installs `dinoadmin`/`dinoci` `authorized_keys`.
- `dinopkg-hub.service` — Hardened systemd unit for `/usr/local/bin/dinopkg-hub`.
- `dinoadmin.conf` / `dinoci.conf` — OpenSSH `Match User` lockdown drop-ins.
- `Caddyfile` — Caddy HTTP/HTTPS reverse proxy configuration.
- `hub.env.example` — Non-secret runtime configuration template.

## Deploying All 3 Binaries (`dinopkg-hub`, `dinopkg-admin`, `dinopkg-sign-oracle`)

```bash
./services/dinopkg/deploy/deploy-remote.sh <PUBLIC_IP> \
  path/to/dinopkg-hub \
  path/to/dinopkg-admin \
  path/to/dinopkg-sign-oracle
```

## Live QEMU E2E Verification (`run-qemu-imh6-e2e.py`)

Runs host-native `qemu-aarch64` (`-accel hvf` per §10.6; `x86_64` verified via ELF64/W^X audit) in an isolated `target/imh6-work/qemu-aarch64/` workspace with strictly event-driven PTY + QMP `quit` hooks (zero `time.sleep`, no `hostfwd`):

```bash
python3 services/dinopkg/deploy/run-qemu-imh6-e2e.py --arch aarch64
```

