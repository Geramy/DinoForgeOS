# Motorola Edge 70 Fusion (`moto-edge70-fusion`)

Target profile for **Motorola Edge 70 Fusion** (`marvel` / `marvel_g`, Qualcomm Snapdragon 7s Gen 3 `SM7635`).

> **Verification status:** Full `xtask build --profile moto-edge70-fusion`, `boot.img` v4 executable `ARMd` + `DFSTUB01` format verification, and `boot-board-android-abl` board tests pass. **Physical flashing/booting on a live Moto Edge 70 Fusion unit has NOT yet been tested.**

---

## Hardware & Profile Summary

Defined in [`dinoforge/forge/profiles/moto-edge70-fusion.toml`](../../dinoforge/forge/profiles/moto-edge70-fusion.toml) (probed from real device hardware layout):

- **SoC / CPU:** Qualcomm Snapdragon 7s Gen 3 (`SM7635`), 4x Cortex-A520 + 4x Cortex-A720 (`cortex-a720`, `extra_target_features = "-sve,-sve2"`, `4096 B` pages, `gicv3`, `smmuv3`)
- **GPU:** Qualcomm Adreno 810 (`0x03D0_0000`, Loom target **`adreno_810`**)
- **RAM / Display:** `8 GiB` LPDDR5X, `1272x2772` @ `144 Hz` pOLED (`MDSS` @ `0x0AE0_0000`, `DSI0` @ `0x0AE9_4000`)
- **Peripherals:** Qualcomm Spectra CamSS (`0x0AC1_3000`), LPASS audio (`0x0300_0000`), Goodix optical under-display FP (`0x00A8_0000`) & touch (`0x00A8_4000`), NXP NFC/eSE (`0x00A9_4000`), QCOM PMIC (`0x17A0_0000`), M7635 5G modem (`0x03E0_0000`), WCN6450 Wi-Fi 6E & UWB (`0x1711_0040`)
- **UI Form Factor:** `"phone"`

---

## Building & `fastboot` Deployment

```bash
# Build kernel, userspace, Adreno 810 Loom shaders, and AOSP boot.img v4
cargo run -p xtask -- build --profile moto-edge70-fusion

# Inspect emitted boot image:
#   target/forge/moto-edge70-fusion/dinoforge-moto-edge70-fusion-boot.img
```

Like [`samsung-s25-ultra`](samsung-s25-ultra.md), `pack_android_boot_img_if_needed` wraps `KERNEL.ELF`, `INIT.ELF`, `SYSCONFIG.BIN`, and `BINFS.PACK` inside `boot-board-android-abl`'s executable `ARMd` stub (`code0 = 0x1400_0010` + real AArch64 instructions at `0x40` + `DFSTUB01` at `0x100`).

On an **unlocked** Moto Edge 70 Fusion bootloader (back up stock `boot_a`/`boot_b` images first):

```bash
# 1. Non-destructive RAM boot test via fastboot:
fastboot boot target/forge/moto-edge70-fusion/dinoforge-moto-edge70-fusion-boot.img

# 2. Permanent flash to active slot (e.g. boot_a / boot_b) only after verification:
fastboot flash boot target/forge/moto-edge70-fusion/dinoforge-moto-edge70-fusion-boot.img
```
