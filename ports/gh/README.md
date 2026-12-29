# DinoForgeOS GitHub CLI (`gh`) Port

Upstream `cli/cli` (`v2.74.2`) cross-compiled for DinoForgeOS (`GOOS=dinoforge`) on both `aarch64` (`GOARCH=arm64`) and `x86_64` (`GOARCH=amd64`).

## DinoForgeOS Integrations
- **Class-A FBE Credential & Config Vault (`/users/<user>/vault/gh/`)**:
  - `go-gh/v2/pkg/config` routes `ConfigDir()`, `StateDir()`, `DataDir()`, and `CacheDir()` into `/users/<user>/vault/gh` (resolving `<user>` via `$DINOFORGE_USER` / `$USER` / `$LOGNAME` / `/config/users.toml`, defaulting to `admin`).
  - `zalando/go-keyring/keyring_dinoforge.go` stores OAuth tokens in `/users/<user>/vault/gh/keyring.json` (`0600`) inside the Class-A FBE vault (`UserVaultA = 4`, zeroized on lock). `internal/config` refuses plaintext fallback on `dinoforge` if vault storage fails.
- **Kernel Sandbox `PendingConsentQueue` (`DF_SYS_PERM_REQUEST`)**:
  - `internal/dinoforge/dinoforge.go` + `api/http_client.go` + `internal/authflow/flow.go` + `pkg/cmd/auth/refresh/refresh.go` invoke `DinoforgePermRequest("gh", PERM_KIND_NET, "")` before outbound HTTPS (`api.github.com:443`), surfacing pending `PendingConsentQueue` approval errors instead of bypassing sandbox policy.
  - `internal/dinoforge/dinoforge_audit_{arm64,amd64}.s` embeds non-executed static syscall markers (`FsOpen`, `NetSocket`, `NetConnect`, `NetDnsLookup`, `PermRequest`) so `elf_audit::analyze_elf64` accurately detects `gh`'s network and filesystem capabilities when staged at `/apps/gh/app`.
- **Git Credential Helper (`gh auth git-credential`)**:
  - Speaks standard `git credential` (`get`, `store`, `erase`) over stdin/stdout backed by `/users/<user>/vault/gh/` for `/bin/git`.

## Build
```bash
./ports/gh/scripts/build-gh.sh
```
Outputs:
- `ports/gh/out/aarch64/bin/gh` and `ports/gh/out/aarch64/apps/gh/app`
- `ports/gh/out/x86_64/bin/gh` and `ports/gh/out/x86_64/apps/gh/app`
