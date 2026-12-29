# Motorola Edge 70 Fusion: Android backup/restore and OEM unlocking

## Scope and verdict

The supplied device context is a production Android 16 Motorola Edge 70 Fusion. This note examines standard Android backup/restore mechanisms (ADB full backup/restore, `BackupManager`/backup agents, and cloud-style backup) without root. No ADB mutation, reboot, install, account change, or concurrent device trial was performed.

**Verdict: standard Android backup/restore cannot enable OEM unlocking on this device while `no_moto_oem_unlock` remains effective, without root or a separate privileged Motorola/carrier state-changing operation.** A restore can restore application data and explicitly supported system helpers; it is not a raw system-image or persistent-partition restore and has no standard path that clears this Motorola restriction or writes the OEM-unlock state through `OemLockService`.

## Existing implementations and probes (reviewed first)

The following existing implementations were inspected before adding this research; no new probe or code implementation was created:

| Existing artifact | What it implements / why it matters |
|---|---|
| `/tmp/moto-oem/OemUnlockPreferenceController.smali` | Settings UI. `isOemUnlockAllowedByUserAndCarrier` requires carrier allowance and the absence of `no_factory_reset` and `no_moto_oem_unlock`; `onOemUnlockConfirmed` calls `OemLockManager.setOemUnlockAllowedByUser(true)`. |
| `/tmp/moto-oem/device-OemLockService.smali` and `device-OemLockService-2.smali` | Binder service and backend selection. The service selects a vendor AIDL/HIDL HAL first, then `PersistentDataBlockLock`; the user setter checks admin, Motorola, and carrier authorization before writing device state. |
| `/tmp/moto-oem/device-PersistentDataBlockService-1.smali` | Persistent-data-block Binder implementation. `setOemUnlockEnabled` enforces write permission, admin, and (when enabling) `no_oem_unlock`, `no_moto_oem_unlock`, and `no_factory_reset`, then updates the persistent bit and digest. |
| `/tmp/moto-oem/MotoEnterpriseExtension.smali` and `device-UserRestrictionsUtils.smali` | Motorola enterprise restriction path and restriction metadata. The DPMS extension has its own caller/owner checks; `no_moto_oem_unlock` is in `IMMUTABLE_BY_OWNERS`. |
| Existing probe sources under `account-probe`, `device-owner-probe`, `persistent-probe`, `process-probe`, `settings-probe`, `shell-account-probe`, `system-probe`, and `zygote-probe` | These probe accounts, process identity, restrictions, broadcasts, and Binder calls. They are not Android backup/restore implementations. `account-probe` uses a private `accounts.backup` file for its own account save/restore test; that is not the platform backup framework. No existing backup/restore probe was found. |
| `/tmp/moto-oem/SettingsProvider.smali` | Contains settings restore-preservation/override machinery, but this is settings-provider behavior, not an OEM-unlock or user-restriction restore path. Direct secure/global settings writes were already ruled out in the task context. |

## Findings

1. **The platform backup format is application/package data, not a complete device image.** AOSP Android 16 `BackupManager` documentation says a backup operation launches the application's `BackupAgent`; `FullBackup` maps backup domains to app files, databases, shared preferences, roots, external files, and shared storage. The system backup agent registers helpers for items such as account sync settings, preferred activities, notifications, permissions, usage stats, shortcuts, accounts, display, and input. Its `onFullBackup` method is empty, and its legacy file-restore handling recognizes wallpaper files. Neither the registered helper list nor the full-backup domain mapping contains a user-restriction or OEM-lock/PDB restore operation. Sources: AOSP `BackupManager.java`, `FullBackup.java`, and `SystemBackupAgent.java` at the Android 16 tag listed under Sources.

2. **The OEM-unlock allowed bit is persistent state outside those app-data domains.** AOSP `PersistentDataBlockService` obtains its block path from the `ro.frp.pst` system property (or a GSI sandbox in the GSI case), opens the block with `RandomAccessFile(..., "rw")`, and writes the OEM-unlock boolean at `getBlockDeviceSize() - 1`, followed by `channel.force(true)`. The local Motorola smali likewise calls `doSetOemUnlockEnabledLocked` and `computeAndWriteDigestLocked`. Thus an app backup/restore archive has no standard domain that reads or writes this block. Sources: AOSP `PersistentDataBlockService.java` (constants, constructor, `getBlockOutputChannelIgnoringFrp`, `doSetOemUnlockEnabledLocked`, and `setOemUnlockEnabled`); local `device-PersistentDataBlockService-1.smali`.

3. **The normal user setter is gated by the very restriction that backup/restore does not restore.** In the supplied Motorola bytecode, `OemLockService$2.setOemUnlockAllowedByUser` checks `isOemUnlockAllowedByAdmin()`, `isOemUnlockAllowerByMoto()`, and carrier allowance. The Motorola check negates `UserManager.hasUserRestriction("no_moto_oem_unlock", UserHandle.SYSTEM)`. Only after those checks does it call `mOemLock.setOemUnlockAllowedByDevice(value)` and update the persistent-data-block bit. The PDB Binder setter independently enforces `no_moto_oem_unlock` when setting the bit to true. Therefore restoring an archive cannot merely flip the UI or settings value and make the toggle effective; the service-side authorization still fails while the restriction remains. Sources: local `device-OemLockService-2.smali` (source lines 172-200), `device-OemLockService.smali` (source lines 257-274), and `device-PersistentDataBlockService-1.smali` (source lines 1205-1223).

4. **The restriction is deliberately not owner-changeable through the ordinary device/profile-owner path.** `device-UserRestrictionsUtils.smali` includes `no_moto_oem_unlock` in `IMMUTABLE_BY_OWNERS`. `MotoEnterpriseExtension.smali` has a separate Motorola DPMS restriction API with caller and owner enforcement; its existence does not make an ordinary backup agent or device/profile owner able to clear the restriction. This matches the task's already-established owner result. Sources: local `device-UserRestrictionsUtils.smali` (`IMMUTABLE_BY_OWNERS` initialization) and `MotoEnterpriseExtension.smali` (`enforceCanSetRestrictionByMotoDPMS`, `setUserRestrictionByMotoDpmsInternal`).

5. **Enabling OEM unlock is distinct from unlocking the bootloader.** The local `isDeviceOemUnlocked` implementation reads `ro.boot.flash.locked`; AOSP `PersistentDataBlockLock.setOemUnlockAllowedByDevice` explicitly notes that setting the device-allowed value “doesn't actually do any unlocking.” Consequently, even a successful persistent-bit write would not itself prove that the bootloader is unlocked. Sources: local `device-OemLockService-2.smali` (source lines 240-243) and AOSP `PersistentDataBlockLock.java`.

## Android 16 limitations

- **Legacy ADB backup/restore still exists, but it is not a general system restore.** The Android 16 source retains full-backup and restore machinery, so “Android 16 has no backup/restore” would be too broad. The limitation is scope: app data and registered helpers, not `/data`, the PDB block, or arbitrary Motorola provisioning state.
- **ADB backup has additional app-data restrictions.** Android's official Android 12 behavior_changes documentation states that for apps targeting API 31 or higher, `adb backup` excludes app data from the exported system data unless the app opts in with `android:debuggable=true`. Android 16 inherits this restriction; a production, non-debuggable app cannot be assumed to contribute its private data to an ADB archive. Source: https://developer.android.com/about/versions/12/behavior-changes-12#adb.
- **App-initiated restore is not a general fallback.** In the Android 16 `BackupManager.java`, `requestRestore(RestoreObserver)` is deprecated and documented as a no-op in Android P and later; the system-API overload also returns `-1` with a warning. This further weakens the idea that an ordinary app can trigger a restorative state change on demand.
- **A settings restore is not an OEM-state restore.** The local settings provider has restore-preservation fields, but the service checks user restrictions and persistent/bootloader state, not just `Settings.Global` or `Settings.Secure`. The task already rules out direct secure/global writes as a solution.

## Inferences

- A normal `adb backup`/`adb restore` or BackupManager restore can change application data and the explicitly supported helper data, but it does not invoke the Motorola DPMS API, `UserManager.setUserRestriction`, or `OemLockManager.setOemUnlockAllowedByUser` as part of the standard restore format.
- Even if an archive happened to contain a settings or app-preference value with a similar name, that would not clear the base/effective `no_moto_oem_unlock` restriction or write the persistent OEM bit. The service-side checks in findings 2-4 remain authoritative.
- The verdict also covers a vendor-HAL backend. The local service prefers AIDL/HIDL HALs over the PDB fallback, so the PDB finding alone would not prove every backend. The independent restriction gate and the absence of a standard backup/restore operation for either backend are what make the verdict backend-independent for ordinary backup/restore.
- A custom privileged backup agent could, in principle, perform additional writes, but that would be a separate custom implementation and would need to demonstrate the actual restriction/PDB/HAL write. It would not be evidence that stock Android backup/restore can enable OEM unlocking.

## Gaps

- No device properties, Binder dumps, restriction bundles, backup archives, or logcat output were queried in this run; the device-specific backend and current provisioning writer were not directly observed.
- The exact Motorola server/provisioning response and the component that clears `no_moto_oem_unlock` remain outside this backup/restore question.
- Vendor AIDL/HIDL HAL implementations were not supplied in full; their internal persistence details are therefore not asserted.
- No empirical factory-reset, reboot, fastboot, or restore trial was run. The verdict is a source-based ruling-out of standard backup/restore, not a claim about every possible Motorola provisioning flow.
- The public AOSP sources are Android 16 tag sources; Motorola's vendor extensions are established from the supplied local smali rather than public Motorola source.

## Safe next experiment or reasoned ruling-out

**Reasoned ruling-out is complete; device mutation is not required for this conclusion.** Repeating an ordinary ADB backup/restore trial would not exercise a missing authorization/persistence path and would add device mutations without addressing the decisive checks.

If the parent later authorizes a separate, serialized device experiment, the smallest useful test is a single factory-reset/reprovisioning trial with read-only baseline and after-state captures of `ro.boot.flash.locked`, `ro.frp.pst`, user restrictions, `oem_lock`, and persistent-data-block state. That trial must be approved separately because it includes a reboot/factory reset and may erase data. It should not be represented as another backup/restore trial. No such mutation was performed here.

## Sources

Local supplied artifacts (read directly):

- `/tmp/moto-oem/OemUnlockPreferenceController.smali`
- `/tmp/moto-oem/device-OemLockService.smali`
- `/tmp/moto-oem/device-OemLockService-2.smali`
- `/tmp/moto-oem/device-PersistentDataBlockService-1.smali`
- `/tmp/moto-oem/MotoEnterpriseExtension.smali`
- `/tmp/moto-oem/device-UserRestrictionsUtils.smali`
- `/tmp/moto-oem/SettingsProvider.smali`
- Existing probe sources listed above.

Public sources fetched with Python `urllib` (no unavailable web tools required), all AOSP links at `refs/tags/android-16.0.0_r1`:

- https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-16.0.0_r1/core/java/android/app/backup/BackupManager.java
- https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-16.0.0_r1/core/java/android/app/backup/FullBackup.java
- https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-16.0.0_r1/services/core/java/com/android/server/backup/SystemBackupAgent.java
- https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-16.0.0_r1/services/core/java/com/android/server/oemlock/OemLockService.java
- https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-16.0.0_r1/services/core/java/com/android/server/oemlock/PersistentDataBlockLock.java
- https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-16.0.0_r1/services/core/java/com/android/server/pdb/PersistentDataBlockService.java
- https://developer.android.com/about/versions/12/behavior-changes-12#adb
