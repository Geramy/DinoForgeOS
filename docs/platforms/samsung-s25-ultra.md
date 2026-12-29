# Samsung Galaxy S25 Ultra (`samsung-s25-ultra-sm-s938w`)

Target profile for **Samsung Galaxy S25 Ultra** (`SM-S938B` international unlockable SKU; shares silicon with `SM-S938W`).

> **Important Bootloader Lock Warning (`SM-S938W` vs `SM-S938B`):**
> North American / Canadian **`SM-S938W`** units ship with Samsung's locked **S-Boot** bootloader (no OEM Unlock toggle in Developer Options) and cannot boot unsigned/custom `boot.img` images. The international **`SM-S938B`** variant shares identical `SM8750-AC` silicon and can boot the generated AOSP **`boot.img` v4** image once bootloader-unlocked.
>
> **Verification status:** `xtask build --profile samsung-s25-ultra-sm-s938w`, `boot.img` v4 `ARMd` + `DFSTUB01` format checks, and `boot-board-android-abl` FDT/MMIO pipeline tests pass. **Physical device booting has NOT yet been tested on retail S25 Ultra hardware.**

---

## Hardware & Profile Summary

Defined in [`dinoforge/forge/profiles/samsung-s25-ultra-sm-s938w.toml`](../../dinoforge/forge/profiles/samsung-s25-ultra-sm-s938w.toml):

- **SoC / CPU:** Qualcomm Snapdragon 8 Elite for Galaxy (`SM8750-AC`), 8x Qualcomm Oryon ARMv9.2-A (`cortex-a720`, `extra_target_features = "-sve,-sve2"`, `4096 B` pages, `gicv3`, `smmuv3`)
- **GPU & NPU:** Qualcomm Adreno 830 (`0x03D0_0000`, Loom target **`adreno_830`**) + Hexagon v79 NPU (`0x3000_0000`, Loom target **`qcom-hexagon-v79`**)
- **RAM / Storage:** `12 GiB` LPDDR5X (`resolve_profile_ram_bytes`), UFS 4.0 (`0x01D8_4000`, MCQ + ICE)
- **Display / Cameras:** Dynamic AMOLED 2X `1440x3120` LTPO (`MDSS` @ `0x0AE0_0000`), Spectra CamSS (`0x0AC1_3000`)
- **Peripherals:** Wacom S-Pen (`0x00A9_0000`), Qualcomm 3D Sonic Gen 2 ultrasonic fingerprint (`0x00A8_0000`), NXP NFC/eSE (`0x00A9_4000`), WCN7851 Wi-Fi 7 (`0x1711_0040`), Snapdragon X80 modem (`0x03E0_0000`), SM8750 LPASS & PMIC
- **UI Form Factor:** `"phone"` (mobile shell, lock screen, OOBE, keyboard avoidance + OSK `Hide` button)

---

## Android Boot Image v4 (`android_abl_arm64`)

[`forge/builder/src/boot_images.rs`](../../forge/builder/src/boot_images.rs) (`pack_android_boot_img_if_needed`) wires [`dinoforge/boot/boards/android_abl_arm64`](../../dinoforge/boot/boards/android_abl_arm64) (`build_android_arm64_image_stub`) into `dinoforge-samsung-s25-ultra-sm-s938w-boot.img`:

- **4096-byte aligned AOSP `ANDROID!` `boot_img_hdr_v4`** (`header_size = 1584`)
- **Kernel section (`0x1000`):** Starts with a 64-byte ARM64 Linux `Image` header (`code0 = 0x1400_0010` = `b #0x40`, `"ARMd"` magic at `0x38`, `flags = 0x0A`), followed at `0x40` by **real executable AArch64 instructions** (never `\x7fELF`, `MZ`, or `0x00000000`), and at `0x100` by the BLAKE3-checksummed **`DFSTUB01`** bundle embedding `KERNEL.ELF`, optional `KERNEL.SIG`, `INIT.ELF`, `BINFS.PACK`, `SYSCONFIG.BIN`, and `BOOT.POLICY`.
- **Ramdisk section:** `BINFS.PACK` root payload (`AndroidAblBoard` parses ABL's DTB `/chosen`, `/memory`, and `simple-framebuffer`, verifies Tier-0 kernel signature, loads ELF64 segments, builds 4-level page tables, and hands `BootInfo` to `_start`).

---

## Building & `fastboot` Deployment (`SM-S938B` Unlocked Only)

```bash
# Build specialized kernel, userspace, Adreno 830 / Hexagon v79 Loom artifacts, and boot.img v4
cargo run -p xtask -- build --profile samsung-s25-ultra-sm-s938w

# Output: target/forge/samsung-s25-ultra-sm-s938w/dinoforge-samsung-s25-ultra-sm-s938w-boot.img
```

Test non-destructively first on an unlocked **`SM-S938B`**:

```bash
# One-shot RAM boot without touching internal boot partition:
fastboot boot target/forge/samsung-s25-ultra-sm-s938w/dinoforge-samsung-s25-ultra-sm-s938w-boot.img

# Or flash to the active slot only after verifying boot & keeping stock boot.img backup:
fastboot flash boot target/forge/samsung-s25-ultra-sm-s938w/dinoforge-samsung-s25-ultra-sm-s938w-boot.img
```
