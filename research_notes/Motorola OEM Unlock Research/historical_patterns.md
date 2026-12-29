# Historical Android/Motorola OEM-unlock patterns

## Scope and method

This note retries the historical research after the earlier researcher had no web tools. It compares AOSP fastboot and OEM-lock implementations across Android generations, then relates that history to the supplied Motorola Edge 70 Fusion artifacts. Public sources were fetched with Python `urllib`; AOSP and Motorola primary-source URLs are listed below. Local smali/DEX artifacts and the two existing research notes were inspected read-only before this note was written.

The device constraints in the task are respected: no ADB commands, mutations, reboots, installs, or concurrent device trials were performed. The already-established facts used here are that the production device runs Android 16 without root, `fastboot oem unlock` with the supplied code still reports `Check OEM unlocking`, direct settings writes do not clear `no_moto_oem_unlock`, and ordinary owner apps cannot change that restriction.

## Findings

### Existing implementations reviewed first

The following local implementations were reviewed before drawing new historical conclusions:

- `/tmp/moto-oem/OemUnlockPreferenceController.smali`: the constructor gates the preference on `ro.oem_unlock_supported == "1"` (lines 32-73). `enableOemUnlockPreference` requires both a locked bootloader and `isOemUnlockAllowedByUserAndCarrier()` (lines 107-130). The latter requires carrier permission and the absence of base-user restrictions `no_factory_reset` and `no_moto_oem_unlock` (lines 370-420). Confirming the preference calls `OemLockManager.setOemUnlockAllowedByUser(true)` (lines 503-513).
- `/tmp/moto-oem/device-OemLockService-2.smali`: the Binder implementation enforces permissions, checks admin/carrier/Motorola restrictions before `setOemUnlockAllowedByUser`, computes `carrierAllowed && deviceAllowed` in `isOemUnlockAllowed`, and reads `ro.boot.flash.locked` for `isDeviceOemUnlocked` (notably lines 63-158 and 287-400).
- `/tmp/moto-oem/device-OemLockService.smali`: the service selects a vendor AIDL/HIDL lock implementation or the persistent-data-block fallback and synchronizes the persistent OEM-unlock bit.
- `/tmp/moto-oem/device-PersistentDataBlockService-1.smali`: the PDB Binder implementation requires the OEM-unlock write permission and an admin user; its Motorola version checks `no_oem_unlock`, `no_moto_oem_unlock`, and `no_factory_reset` when enabling, then writes the block and digest (lines 1676-1746).
- `/tmp/moto-oem/device-UserRestrictionsUtils.smali`, `/tmp/moto-oem/MotoEnterpriseExtension.smali`, and `/tmp/moto-oem/no-moto-references.txt`: these supply the restriction names, restriction-change listener references, and the separate Motorola DPMS restriction-update path. They do not establish that an ordinary app can write the restriction.
- Existing notes `/Users/geramyloveless/Documents/Development/DinoForgeOS/research_notes/Motorola OEM Unlock Research/android16_code.md` and `motorola_server.md` were read. The `research-work/android16`, `backup`, `history`, and `server` directories are empty; there is no additional implementation there to reuse.

**Correction to a prior prose note:** `android16_code.md` describes the local `isDeviceOemUnlocked` return values backwards. Direct inspection of `device-OemLockService-2.smali` lines 63-94 shows that equality with `"0"` branches to the return-`1` path; other values return `0`. This agrees with AOSP's `ro.boot.flash.locked == "0"` interpretation. The correction does not change the conclusion that this is a bootloader-state property, not a settings value.

### Historical comparison

| Generation / layer | What the primary source shows | Unlock method and implication |
|---|---|---|
| Android 4.4-era fastboot | AOSP `fastboot.c` has `do_oem_command`, which concatenates the supplied arguments and queues an OEM-specific command with `fb_queue_command` (`android-4.4.4_r2`, lines 822-836; dispatch at 1087-1088). [S2] | The host fastboot tool forwards `oem ...`; the bootloader, not the host tool, owns the command's policy and state transition. This is the earliest pattern relevant to the supplied `fastboot oem unlock <code>` command. |
| Verified-boot context across generations | AOSP's Verified Boot documentation says Android 4.4 added Verified Boot 1, Android 7.0 began strict enforcement, and Android 8.0 and higher use AVB. [S1] | Unlocking is a verified-boot/bootloader security transition, not merely a developer-settings toggle. The exact bootloader policy remains device-specific. |
| Android 8/9 OEM-lock API | AOSP `OemLockManager` is present at the Android 8 and 9 tags. Its documentation says multiple actors must agree, and it exposes separate carrier and user setters, with permissions and an optional carrier signature. [S5, S6] | Android gains a framework-level eligibility/consent plane. It does not eliminate the bootloader's fastboot operation. |
| Android 9 fastboot | AOSP `fastboot.cpp` still has `do_oem_command` as an OEM-specific pass-through (lines 1321-1328), while also documenting `flashing unlock`, `flashing lock`, and related commands (lines 343-355, 1836-1842). [S3] | Framework eligibility and fastboot commands coexist; the command name alone does not prove which policy plane will authorize the transition. |
| Android 10 through Android 16 AOSP baseline | The relevant `OemLockManager` carrier/user API remains present at the Android 10 and 16 tags. [S7, S8] Android 16 `OemLockService` selects AIDL, HIDL, or persistent-data-block backends, enforces permissions/admin checks, combines carrier and device allowance, and synchronizes the PDB bit. [S9] | The common design is a layered policy with a persistent or vendor-backed state store and a bootloader-enforced final state. Motorola can add another consent/restriction layer without changing the underlying pattern. |
| Android 16 persistent state | AOSP `PersistentDataBlockService` documents an OEM Unlock bit in the persistent data block and says the data survives factory resets not initiated through Settings (but is wiped by a Settings-initiated factory reset). Its Binder setter requires write permission and admin; its internal force-write updates the block and digest. [S10] | A settings value, a PDB bit, a user restriction, and the actual bootloader lock are related but distinct observables. Persistence can also make the effect appear only after a later reset/boot sequence. |
| Motorola Edge 70 Fusion local implementation | The supplied Motorola bytecode adds `no_moto_oem_unlock` to both the preference's enablement calculation and the service/PDB authorization paths. [L1-L4] | Motorola's grey switch is consistent with an additional OEM/carrier consent gate. A direct settings write that does not clear that restriction cannot be expected to unlock the bootloader. |

### Common pattern applicable to this device

The common pattern is **not “one switch controls unlock.”** It is a two-plane, consent-based state machine:

1. **Eligibility/policy plane:** Android framework APIs, user restrictions, carrier/Motorola provisioning, and a vendor HAL or persistent data block record whether unlocking is allowed.
2. **Enforcement plane:** the bootloader owns the actual lock state and processes fastboot commands. AOSP exposes the bootloader state through `ro.boot.flash.locked`; fastboot's `oem` command is a pass-through to device-specific bootloader logic.

For the Edge 70 Fusion, the local artifacts make the Motorola restriction an additional gate in both the UI and service. Consequently, the most useful historical lesson is that the supplied fastboot command and a settings write can each succeed at their own layer while the bootloader still refuses the transition. The command's `Check OEM unlocking` response is therefore evidence to investigate authorization and persistent state, not proof that the unlock code or command syntax is necessarily wrong.

## Inferences and specific Android 16 hypotheses

These are hypotheses, not device-test results. Each has an observable prediction that could be checked later without assuming root.

1. **High confidence: Motorola/carrier consent is still the blocking gate.** AOSP explicitly models agreement among multiple actors, and the Motorola bytecode adds `no_moto_oem_unlock` to the preference and setter checks. If this restriction remains present, enabling the ordinary settings switch or writing `oem_unlock_allowed` will not clear it. **Prediction:** the restriction remains set while the fastboot response remains `Check OEM unlocking`, even if a settings value changes.
2. **High confidence: the persistent/vendor state and bootloader state are separate.** Android 16 selects a vendor HAL or PDB backend, and the service reads `ro.boot.flash.locked` separately. **Prediction:** `ro.oem_unlock_supported`, `oem_unlock_allowed`, the PDB OEM-unlock bit, and `ro.boot.flash.locked` need not change together. The actual Edge 70 backend remains unknown until inspected.
3. **Medium-high confidence: a Motorola-authorized provisioning/DPMS update is more plausible than an ordinary-app write.** AOSP's carrier setter accepts an optional signature, and the local Motorola enterprise code has a separate DPMS restriction-update path with caller/owner checks. **Prediction:** an exact, trusted Motorola/carrier response that invokes the proper privileged handler changes the restriction or carrier state; a generic HTTP “Yes” response that only changes a settings value does not. The exact endpoint, schema, and signature requirements are not yet established.
4. **Medium confidence: a privileged internal PDB write can change eligibility without removing the restriction.** The local PDB code has an internal `forceOemUnlockEnabled` path, while the Binder setter has permission/admin/restriction checks. **Prediction:** a suitably privileged caller may cause a persistent-bit write while `no_moto_oem_unlock` remains set; this is not evidence that an ordinary third-party or owner app has the required permissions. The selected backend must be confirmed before applying this to the phone.
5. **Medium-low confidence: the bootloader may require a different standard fastboot command path.** AOSP Android 16 fastboot supports both `oem [COMMAND...]` pass-through and standard `flashing unlock` commands, but support in a particular Motorola bootloader is not established. **Prediction:** if Edge 70 implements the standard path, `fastboot flashing unlock` could exercise different bootloader logic than `fastboot oem unlock <code>`. No such command was run because this research has no device-mutation authorization.
6. **Medium confidence: persistence/reset timing can hide an otherwise successful eligibility change.** AOSP documents that the PDB OEM-unlock bit survives certain factory resets and is synchronized before factory reset. **Prediction:** even after the correct privileged state change, the visible bootloader state may require the authorized reset/reboot/boot sequence; immediate settings output is not sufficient proof of failure or success.

## Gaps

- No device properties, UID/permission dumps, restriction bundles, PDB contents, HAL availability, fastboot variables, or bootloader logs were queried in this run. The actual Edge 70 build, carrier, backend, and restriction scope are therefore unverified.
- The Motorola support article was requested at its official URL but returned HTTP 403 (Akamai Access Denied) in this environment; the Jina retrieval proxy also received a Cloudflare challenge. It is retained as a primary citation target, but no unquoted Motorola procedure or Edge 70-specific claim is presented as fetched evidence.
- The exact Motorola provisioning hostname, request, response schema, TLS trust requirements, signature validation, and writer of `no_moto_oem_unlock` remain unknown. The existing `motorola_server.md` note correctly leaves these as gaps.
- AOSP sources establish the baseline design, not Motorola's complete vendor implementation. In particular, the local AIDL/HIDL/PDB selection does not prove which branch Edge 70 uses.
- No evidence was gathered that the supplied unlock code is valid for this device, that the bootloader implements `flashing unlock`, or that root/a particular exploit is required. No device trial was performed under the stated constraints.
- The prior `android16_code.md` prose correction noted above should be kept in mind when reusing that note; this file is the only file written by this task.

## Sources

### Public primary sources fetched

- **[S1] AOSP Verified Boot documentation** — https://source.android.com/docs/security/features/verifiedboot (HTTP 200). Supports the Android 4.4/7/8 verified-boot generation context.
- **[S2] AOSP Android 4.4.4 fastboot source** — https://android.googlesource.com/platform/system/core/+/android-4.4.4_r2/fastboot/fastboot.c (fetched as `?format=TEXT`, HTTP 200). `do_oem_command` at lines 822-836 and dispatch at 1087-1088.
- **[S3] AOSP Android 9 fastboot source** — https://android.googlesource.com/platform/system/core/+/android-9.0.0_r1/fastboot/fastboot.cpp (fetched as `?format=TEXT`, HTTP 200). OEM pass-through at lines 1321-1328 and standard flashing-command documentation/dispatch.
- **[S4] AOSP Android 16 fastboot source** — https://android.googlesource.com/platform/system/core/+/android-16.0.0_r1/fastboot/fastboot.cpp (fetched as `?format=TEXT`, HTTP 200). `oem [COMMAND...]` documentation at line 579 and `do_oem_command` at lines 2003-2010.
- **[S5] AOSP Android 8 OemLockManager** — https://android.googlesource.com/platform/frameworks/base/+/android-8.0.0_r1/core/java/android/service/oemlock/OemLockManager.java (HTTP 200). Multiple-actor contract and carrier/user APIs.
- **[S6] AOSP Android 9 OemLockManager** — https://android.googlesource.com/platform/frameworks/base/+/android-9.0.0_r1/core/java/android/service/oemlock/OemLockManager.java (HTTP 200). Same API/contract in the Pie-era source.
- **[S7] AOSP Android 10 OemLockManager** — https://android.googlesource.com/platform/frameworks/base/+/android-10.0.0_r1/core/java/android/service/oemlock/OemLockManager.java (HTTP 200). Confirms persistence of the API into the later generation.
- **[S8] AOSP Android 16 OemLockManager** — https://android.googlesource.com/platform/frameworks/base/+/android-16.0.0_r1/core/java/android/service/oemlock/OemLockManager.java (HTTP 200). Confirms the Android 16 API baseline.
- **[S9] AOSP Android 16 OemLockService** — https://android.googlesource.com/platform/frameworks/base/+/android-16.0.0_r1/services/core/java/com/android/server/oemlock/OemLockService.java (fetched as `?format=TEXT`, HTTP 200). Backend selection at lines 59-75; carrier/user setters and allowance synchronization at lines 135-258.
- **[S10] AOSP Android 16 PersistentDataBlockService** — https://android.googlesource.com/platform/frameworks/base/+/android-16.0.0_r1/services/core/java/com/android/server/pdb/PersistentDataBlockService.java (fetched as `?format=TEXT`, HTTP 200). Persistent-layout/reset documentation at lines 82-128; setter at 1118-1141; internal force-write at 1400-1404.

### Motorola primary citation target (retrieval limitation)

- **[S11] Motorola, “How do I unlock the bootloader on my Motorola device?”** — https://support.motorola.com/us/solution/articles/000179439-how-do-i-unlock-the-bootloader-on-my-motorola-device/ . Requests returned HTTP 403; see Gaps. It is not used to assert an unfetched Edge 70 procedure.

### Local device-artifact evidence

- **[L1]** `/tmp/moto-oem/OemUnlockPreferenceController.smali` — preference gates and user setter call.
- **[L2]** `/tmp/moto-oem/device-OemLockService-2.smali` — Binder authorization, allowance computation, and bootloader-property read.
- **[L3]** `/tmp/moto-oem/device-PersistentDataBlockService-1.smali` — Motorola PDB permission/admin/restriction checks and persistent write.
- **[L4]** `/tmp/moto-oem/device-OemLockService.smali`, `/tmp/moto-oem/device-UserRestrictionsUtils.smali`, `/tmp/moto-oem/MotoEnterpriseExtension.smali`, and `/tmp/moto-oem/no-moto-references.txt` — backend selection, restriction definitions/listener references, and DPMS path.
