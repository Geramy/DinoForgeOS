# DinoForgeOS Application Packaging, Binary Metadata & Discovery Specification (`APP_SPEC`)

This specification defines the **zero-boilerplate, platform-independent** application packaging, ELF64 metadata embedding, publisher identity verification, static capability auditing, and dynamic launcher registration contract for DinoForgeOS across `x86_64`, `aarch64`, and `riscv64`.

Implemented in [`runtime/app-registry`](../runtime/app-registry) (`#![no_std]`, zero heap allocation) and wired directly into [`runtime/loom-ui`](../runtime/loom-ui) and [`/services/sessiond`](../user/bin/src/bin/sessiond/main.rs).

---

## 1. Design Principles

- **Zero boilerplate:** An application binary can declare its identity, icon, accent color, dock pinning, publisher key digest, IPC services, and capabilities in 5 lines of Rust (`declare_dinoforge_app!`) or a single C/C++23 `const` struct placed in `.dinoforge.app`.
- **Zero-manifest fallback:** Standalone ELF64 binaries placed at `/apps/<id>/app` without a `manifest.toml` or `.dinoforge.app` section are still discovered, given a clean derived ID/title, and statically audited for syscall and hardware capabilities.
- **Honest security & publisher identity:** Static binary capabilities discovered from ELF executable/data sections **cannot** be hidden by `manifest.toml`. Same-publisher verification uses constant-time 32-byte SHA-256 public key comparison, and unsigned (all-zero key) binaries **never** match each other.
- **Strictly ISA-agnostic:** Binary metadata structures are `#[repr(C)]`, pointer-free, little-endian POD records identical across `x86_64`, `aarch64`, and `riscv64`.

---

## 2. On-Disk Application Layout (DinoFS)

```text
/apps/
  <app-id>/
    app              # Static Ring-3 ELF64 executable (optional .dinoforge.app & .dinoforge.icon sections)
    manifest.toml    # Optional declarative launcher metadata + sandbox rules
```

At startup, `/services/sessiond` scans DinoFS (`fs::list()`):
1. **Pass 1 (`apps/<id>/manifest.toml`):** Reads the manifest and inspects the sibling ELF executable (`exec` field or default `/apps/<id>/app`).
2. **Pass 2 (standalone `apps/<id>/app`):** Discovers zero-manifest executables via pure ELF64 inspection and static capability auditing.

---

## 3. Binary ELF64 Metadata Section: `.dinoforge.app`

Applications embed a 232-byte `DinoAppMetaV1` record inside an ELF64 section named `.dinoforge.app`. All string fields are UTF-8, NUL-padded fixed byte arrays; all integers are little-endian.

### `DinoAppMetaV1` Binary Layout (`232` bytes, `8`-byte aligned)

| Offset | Size | Field | Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` | `4` | `magic` | `[u8; 4]` | Must be `*b"DFAP"` (`0x44 0x46 0x41 0x50`) |
| `0x04` | `2` | `version` | `u16` | Schema version (`1`) |
| `0x06` | `2` | `flags` | `u16` | Bitmask (`APP_FLAG_*`) |
| `0x08` | `32` | `id` | `[u8; 32]` | Reverse-DNS or short app identifier (e.g. `"org.dinoforge.demo"`) |
| `0x28` | `32` | `display_name` | `[u8; 32]` | User-facing title shown in Dock, Launcher, and Settings |
| `0x48` | `16` | `category` | `[u8; 16]` | Category tag (`"utilities"`, `"graphics"`, `"dev"`, `"media"`, etc.) |
| `0x58` | `32` | `publisher_id` | `[u8; 32]` | Human-readable publisher namespace (e.g. `"org.dinoforge"`) |
| `0x78` | `32` | `publisher_pubkey_sha256` | `[u8; 32]` | SHA-256 digest of the publisher's Ed25519/signing public key (`[0; 32]` = unsigned) |
| `0x98` | `4` | `icon_builtin_id` | `u32` | Built-in `runtime_abi::syscall::ICON_*` SDF vector ID (`0` = default Dino icon) |
| `0x9C` | `4` | `accent_rgba` | `u32` | Squircle accent color in `0xRRGGBBAA` format (e.g. `0x38BDF8FF`) |
| `0xA0` | `64` | `requested_services` | `[u8; 64]` | Comma-separated IPC service names (e.g. `"fs,net,gpu"`) |
| `0xE0` | `8` | `declared_caps` | `u64` | Declared capability bitmask (`CAP_*`) |

### App Flags (`flags: u16`)

| Constant | Bit | Meaning |
| :--- | :--- | :--- |
| `APP_FLAG_PIN_DOCK` | `1 << 0` | Pin app squircle in the Desktop Dock |
| `APP_FLAG_HEADLESS_SERVICE` | `1 << 1` | Background daemon; excluded from Desktop Dock & Mobile/Tablet Launchers |
| `APP_FLAG_SYSTEM_APP` | `1 << 2` | First-party system component |
| `APP_FLAG_HIDE_LAUNCHER` | `1 << 3` | Hidden from launcher grids |

### Capability Bitmask (`declared_caps` / `audited_caps`: `u64`)

| Constant | Bit | Badge | Syscall / Resource Scope |
| :--- | :--- | :--- | :--- |
| `CAP_FS` | `1 << 0` | `FS` | `FsOpen..=FsChdir` (`48..=62`), `allow_paths` |
| `CAP_NET` | `1 << 1` | `NET` | `NetInfo..=NetDnsLookup` (`80..=91`), `allow_net` |
| `CAP_GPU` | `1 << 2` | `GPU` | `AccelQuery..=AccelSubmit` (`64..=67`), `/dev/gpu`, `/sys/loom` |
| `CAP_IPC` | `1 << 3` | `IPC` | `ChannelCreate..=PipeCreate` (`32..=38`), `services` |
| `CAP_CAMERA` | `1 << 4` | `CAM` | `/dev/camera`, `/dev/cam`, camera ISP devices |
| `CAP_MIC` | `1 << 5` | `MIC` | `/dev/mic`, `/dev/audio` |
| `CAP_NFC` | `1 << 6` | `NFC` | `/dev/nfc`, NXP SN220 contactless controller |
| `CAP_DISPLAY` | `1 << 7` | `GFX` | `GfxInfo..=GfxDrawText` (`96..=98`) |
| `CAP_INPUT` | `1 << 8` | `IN` | `InputPoll` (`99`) |
| `CAP_SECURITY` | `1 << 9` | `SEC` | `SecStatus..=PermRevokeApp` (`100..=106`) |
| `CAP_PROC` | `1 << 10` | `PROC` | `TaskSpawn`, `ThreadCreate`, `TaskSpawnEx` (`3, 15, 27`) |
| `CAP_DMA` | `1 << 11` | `DMA` | `VmoPinDma..=DmaUnmap`, `DmaFileToGpu` (`19..=22, 84`) |

---

## 4. Embedded Icon Section: `.dinoforge.icon`

Apps may optionally embed a custom raster icon in an ELF64 section named `.dinoforge.icon`. If absent, the shell renders the crisp built-in SDF vector icon identified by `icon_builtin_id` on an `accent_rgba` Liquid Glass squircle.

### `DinoIconHeaderV1` Binary Layout (`12` bytes, `4`-byte aligned)

| Offset | Size | Field | Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` | `4` | `magic` | `[u8; 4]` | Must be `*b"DFIC"` (`0x44 0x46 0x49 0x43`) |
| `0x04` | `2` | `width` | `u16` | Icon width in pixels (`1..=256`) |
| `0x06` | `2` | `height` | `u16` | Icon height in pixels (`1..=256`) |
| `0x08` | `4` | `format` | `u32` | `1` = tightly-packed RGBA8888 (`width * height * 4` bytes immediately follow) |

---

## 5. Declarative Manifest: `/apps/<id>/manifest.toml`

`manifest.toml` is parsed by `runtime_app_registry::parse_manifest_toml` in `#![no_std]` with zero heap allocation. It carries both launcher presentation metadata and declarative sandbox policy:

```toml
[app]
id = "org.dinoforge.demo"
name = "Demo Sandbox"
exec = "/apps/demo/app"
category = "utilities"
icon = "bolt"                # Friendly name ("terminal", "browser", "camera", "files", "monitor", "bolt", "dino", ...) or numeric ICON_* ID
accent = "#34D399"           # "#RRGGBB", "#RRGGBBAA", or 0xRRGGBBAA
pin_dock = true
publisher = "org.dinoforge"
publisher_key_hex = "1111111111111111111111111111111111111111111111111111111111111111"
services = ["fs", "net"]

[sandbox]
allow_paths = ["/apps/demo", "/tmp"]
allow_net = true
allow_devices = ["gpu0", "nfc0"]
max_vmo_mib = 128
```

### Merge Precedence Rules

When both an ELF64 binary and `manifest.toml` exist:
1. **Static capabilities (`audited_caps`):** Always unioned (`effective_caps = declared_caps | audited_caps | manifest_implied_caps`). A manifest can **never** suppress a capability detected statically in the ELF binary.
2. **Publisher key (`publisher_pubkey_sha256`):** A non-zero key embedded in `.dinoforge.app` takes strict precedence over `publisher_key_hex` in `manifest.toml`.
3. **Launcher presentation:** `name`, `exec`, `icon`, `accent`, `pin_dock`, and `category` from `manifest.toml` refine or override defaults, while `[sandbox]` rules populate `DiscoveredApp::sandbox`.

---

## 6. Publisher Identity & Same-Publisher Trust Boundary

`AppRegistry::same_publisher(app_a, app_b)` determines whether two applications belong to the same cryptographic publisher (for example, to permit shared Class-A vault namespaces or direct same-vendor IPC channels):

1. Both apps must be registered in `AppRegistry`.
2. Both apps must possess a **non-zero** 32-byte `publisher_pubkey_sha256`. Unsigned apps (`[0u8; 32]`) **always** return `false` — even when compared against another unsigned app.
3. The two 32-byte digests are compared in **constant time** (`constant_time_eq_32`, XOR-fold across all 32 bytes with zero early exit).

---

## 7. Automatic Static Binary Capability Auditing

`runtime_app_registry::inspect_elf_app(elf_bytes, exec_path)` performs safe, bounds-checked ELF64 section parsing (`e_shoff`, `e_shentsize`, `e_shnum`, `e_shstrndx`) and audits executable (`SHF_EXECINSTR`) and read-only data (`.rodata`, `.data`) sections **without executing the binary**:

- **Cross-ISA Syscall Pattern Scanning:**
  - **`x86_64` (`EM_X86_64 = 62`):** Detects `mov eax, imm32` (`0xB8 imm32`) / `mov rax, imm32` (`0x48 0xC7 0xC0 imm32`) followed by `syscall` (`0x0F 0x05`).
  - **`aarch64` (`EM_AARCH64 = 183`):** Detects `movz x8/w8, #imm16` followed by `svc #0` (`0xD400_0001`).
  - **`riscv64` (`EM_RISCV = 243`):** Detects `addi a7, x0, imm12` followed by `ecall` (`0x0000_0073`).
  - Maps detected DinoForgeOS `SyscallNr` numbers directly to `CAP_FS`, `CAP_NET`, `CAP_GPU`, `CAP_IPC`, `CAP_DISPLAY`, `CAP_INPUT`, `CAP_SECURITY`, `CAP_PROC`, and `CAP_DMA`.
- **Capability & Device Token Scanning:** Scans `.text`/`.rodata` for explicit markers (`CAP_FS`, `CAP_NET`, `CAP_GPU`, `CAP_IPC`, `CAP_CAMERA`, `CAP_MIC`, `CAP_NFC`) and device/protocol paths (`/dev/camera`, `/dev/mic`, `/dev/nfc`, `/dev/gpu`, `/sys/loom`, `https://`, `tcp://`).

The resulting capability badge (e.g. `FS · NET · GPU`) is displayed live in **Settings → Apps & Perms** alongside the publisher identity and an interactive **Revoke / Allow** toggle wired to `perm::revoke_app`.

---

## 8. Authoring Examples

### Rust (`declare_dinoforge_app!`)

Minimal 5-line declaration:

```rust
#![no_std]
#![no_main]

runtime_app_registry::declare_dinoforge_app! {
    id: "org.dinoforge.demo",
    name: "Demo App",
    publisher: "org.dinoforge",
}
```

Full declaration with icon, accent, dock pin, publisher key digest, services, and capabilities:

```rust
use runtime_app_registry::{APP_FLAG_PIN_DOCK, CAP_FS, CAP_GPU, declare_dinoforge_app};

declare_dinoforge_app! {
    id: "org.dinoforge.studio",
    name: "Loom Studio",
    publisher: "org.dinoforge",
    category: "graphics",
    publisher_pubkey_sha256: [0x42; 32],
    icon_builtin_id: 8,         // ICON_MONITOR
    accent_rgba: 0xF59E0BFF,
    flags: APP_FLAG_PIN_DOCK,
    services: "fs,gpu,ipc",
    caps: CAP_FS | CAP_GPU,
}
```

### C / C++23 (`__attribute__((section(".dinoforge.app")))`)

```cpp
#include <cstdint>

struct alignas(8) DinoAppMetaV1 {
    char     magic[4];                     // "DFAP"
    uint16_t version;                      // 1
    uint16_t flags;                        // bit 0 = APP_FLAG_PIN_DOCK
    char     id[32];                       // NUL-padded UTF-8
    char     display_name[32];             // NUL-padded UTF-8
    char     category[16];                 // NUL-padded UTF-8
    char     publisher_id[32];             // NUL-padded UTF-8
    uint8_t  publisher_pubkey_sha256[32];  // SHA-256 of publisher public key
    uint32_t icon_builtin_id;              // runtime_abi::syscall::ICON_*
    uint32_t accent_rgba;                  // 0xRRGGBBAA
    char     requested_services[64];       // Comma-separated IPC services
    uint64_t declared_caps;                // CAP_* bitmask
};
static_assert(sizeof(DinoAppMetaV1) == 232, "DinoAppMetaV1 ABI size mismatch");

struct alignas(4) DinoIconHeaderV1 {
    char     magic[4];  // "DFIC"
    uint16_t width;     // 1..=256
    uint16_t height;    // 1..=256
    uint32_t format;    // 1 = RGBA8888
};
static_assert(sizeof(DinoIconHeaderV1) == 12, "DinoIconHeaderV1 ABI size mismatch");

__attribute__((section(".dinoforge.app"), used))
extern const DinoAppMetaV1 DINOFORGE_APP_META = {
    .magic                   = {'D', 'F', 'A', 'P'},
    .version                 = 1,
    .flags                   = 1u << 0, // APP_FLAG_PIN_DOCK
    .id                      = "org.dinoforge.cppdemo",
    .display_name            = "C++23 Studio",
    .category                = "dev",
    .publisher_id            = "org.dinoforge",
    .publisher_pubkey_sha256 = {0x42, 0x42, 0x42, 0x42 /* ... 32 bytes */},
    .icon_builtin_id         = 16, // ICON_BOLT
    .accent_rgba             = 0x38BDF8FF,
    .requested_services      = "fs,gpu",
    .declared_caps           = (1ull << 0) | (1ull << 2), // CAP_FS | CAP_GPU
};

// Optional custom 2x2 RGBA8888 icon embedded in `.dinoforge.icon`:
struct alignas(4) EmbeddedIcon2x2 {
    DinoIconHeaderV1 hdr;
    uint32_t         pixels[4];
};

__attribute__((section(".dinoforge.icon"), used))
extern const EmbeddedIcon2x2 DINOFORGE_APP_ICON = {
    .hdr    = {{'D', 'F', 'I', 'C'}, 2, 2, 1},
    .pixels = {0x38BDF8FF, 0x34D399FF, 0xA78BFAFF, 0xF59E0BFF},
};
```

> **Linker note:** Ensure your linker script keeps `.dinoforge.app` and `.dinoforge.icon` using `KEEP(*(.dinoforge.app))` and `KEEP(*(.dinoforge.icon))` when linking with `--gc-sections`.
