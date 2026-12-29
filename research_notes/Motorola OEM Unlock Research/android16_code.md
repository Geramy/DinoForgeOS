# Motorola Android 16 OEM-unlock bytecode note

## Scope and method

This note is based only on local bytecode inspection. No ADB command, reboot, install, account change, or other device-state mutation was performed. The supplied smali files were read directly. The DEX class/method tables and code items were also inspected locally in:

- `/tmp/moto-oem/services-jar/classes.dex`, `classes2.dex`, and `classes3.dex`;
- `/tmp/moto-oem/enterprise-dex/moto-enterprise.dex`, `moto-enterprise-internal.dex`, and `service-moto-enterprise.dex`;
- `/tmp/moto-oem/framework-jar/classes3.dex` for the Binder stub permission checks.

The OEM-lock implementation is in `services-jar/classes2.dex`; the preference controller is supplied as `OemUnlockPreferenceController.smali`. A class-name scan of the three enterprise DEX files did not find `OemLockService` or `PersistentDataBlockLock` definitions. The enterprise code is relevant to the separate Motorola DPMS restriction path, not to the preference's direct enablement formula.

## Short answer: when the box is grey

For the normal supported-device path, the controller computes:

```text
preferenceEnabled =
    !isDeviceOemUnlocked()
    && isOemUnlockAllowedByCarrier()
    && !hasBaseUserRestriction("no_factory_reset", currentUser)
    && !hasBaseUserRestriction("no_moto_oem_unlock", currentUser)
```

Thus the box is grey when the bootloader is already unlocked, the carrier/backend disallows OEM unlock, or either base restriction is present for the current user. `updateState` then calls `RestrictedSwitchPreference.checkRestrictionAndSetDisabled` for `no_factory_reset` and `no_moto_oem_unlock`, so framework/admin restriction handling can disable it again after the controller's own `setEnabled` call. The checked state is a separate value and is not the enablement condition.

There is also an availability gate before this formula: the constructor only obtains an `OemLockManager` when `ro.oem_unlock_supported` equals `"1"`; otherwise `mOemLockManager` is null and `isAvailable()` returns false (`OemUnlockPreferenceController.smali`, constructor and `isAvailable`, source lines 63-80).

## Preference-controller evidence and user flow

### Enablement

- `OemUnlockPreferenceController.smali`, `enableOemUnlockPreference` (file lines 107-131; source `.line 212`): calls `isBootloaderUnlocked()` and returns true only when that is false and `isOemUnlockAllowedByUserAndCarrier()` is true.
- `isBootloaderUnlocked` (file lines 357-368): delegates to `OemLockManager.isDeviceOemUnlocked()`.
- `isOemUnlockAllowedByUserAndCarrier` (file lines 370-421; source `.line 237-242`): obtains the current user with `UserHandle.myUserId()`/`UserHandle.of`, requires `OemLockManager.isOemUnlockAllowedByCarrier()`, and requires both `UserManager.hasBaseUserRestriction("no_factory_reset", user)` and `hasBaseUserRestriction("no_moto_oem_unlock", user)` to be false.
- `updateState` (source `.line 112-125`): first sets the switch checked value from `isOemUnlockedAllowed()`, clears the disabled-by-admin state, calls `setEnabled(enableOemUnlockPreference())`, and then applies `checkRestrictionAndSetDisabled("no_factory_reset")` and, if still enabled, `checkRestrictionAndSetDisabled("no_moto_oem_unlock")`.
- `handleDeveloperOptionsToggled` (file lines 133-163) repeats the enable calculation and applies the `no_factory_reset` restriction check when the developer-options switch is toggled.

The summary text has additional branches, but they do not change the formula. `updateOemUnlockSettingDescription` selects the bootloader-unlocked summary first, then the SIM-locked summary from `isSimLockedDevice()`, then the connectivity/locked summary. `isSimLockedDevice` checks `android.hardware.telephony.carrierlock` and `TelephonyManager.getAllowedCarriers`; it is not an additional enablement test.

### What happens when the user turns it on

`onPreferenceChange` shows keyguard confirmation for an enable request and then `confirmEnableOemUnlock()` shows the warning dialog. `onOemUnlockConfirmed` calls `OemLockManager.setOemUnlockAllowedByUser(true)`. Turning the switch off calls `setOemUnlockAllowedByUser(false)` in `onPreferenceChange`/`onActivityResult`. Dismissing the warning calls `updateState` again. Relevant methods are `onPreferenceChange` (file lines 533-581), `onActivityResult` (453-492), `onOemUnlockConfirmed` (503-514), and `onOemUnlockDismissed` (516-531).

The service-side setter, rather than the preference's colour, is the final authorization point.

## Binder API and service authorization

`OemLockService.onStart` publishes the binder as `"oem_lock"` (`device-OemLockService.smali`, `onStart`). The service chooses its backend in `getOemLock(Context)` in this order:

1. `VendorLockAidl` if the AIDL HAL is present;
2. otherwise `VendorLockHidl` if the HIDL HAL is present;
3. otherwise `PersistentDataBlockLock`.

This is direct evidence from `device-OemLockService.smali`, `getOemLock` (source `.line 66-74`). Which branch a particular device takes is not established by bytecode alone.

The generated stub in `framework-jar/classes3.dex`, `android/service/oemlock/IOemLockService$Stub`, enforces these permissions before the implementation methods run:

| Stub method | Permission/check |
|---|---|
| `getLockName_enforcePermission`, `isOemUnlockAllowedByCarrier_enforcePermission`, `setOemUnlockAllowedByCarrier_enforcePermission` | `android.permission.MANAGE_CARRIER_OEM_UNLOCK_STATE` |
| `isOemUnlockAllowedByUser_enforcePermission`, `setOemUnlockAllowedByUser_enforcePermission` | `android.permission.MANAGE_USER_OEM_UNLOCK_STATE` |
| `isDeviceOemUnlocked_enforcePermission`, `isOemUnlockAllowed_enforcePermission` | `PermissionEnforcer.enforcePermissionAnyOf` over arrays initialized with `android.permission.READ_OEM_UNLOCK_STATE` and `android.permission.OEM_UNLOCK_STATE` |

The stub code offsets are approximately `0x3d4c84`, `0x3d4cb4`, `0x3d4ce4`, `0x3d4d14`, `0x3d4d44`, `0x3d4d74`, and `0x3d4da4`; its `<clinit>` is at `0x3d4be0`. Each `OemLockService$2` method also invokes the corresponding `invoke-super ..._enforcePermission` before doing its own work (`device-OemLockService-2.smali`).

Important implementation methods in `device-OemLockService-2.smali` are:

- `isDeviceOemUnlocked` (source `.line 240-243`): reads `ro.boot.flash.locked`; returns `1` when the property equals `"0"` (bootloader unlocked), and returns `0` for every other value, including an unexpected value.
- `isOemUnlockAllowedByCarrier` (`.line 157-163`): delegates to `mOemLock.isOemUnlockAllowedByCarrier()` after clearing Binder identity.
- `isOemUnlockAllowedByUser` (`.line 206-212`): delegates to `mOemLock.isOemUnlockAllowedByDevice()`.
- `isOemUnlockAllowed` (`.line 224-234`): computes `carrierAllowed && deviceAllowed`, calls `setPersistentDataBlockOemUnlockAllowedBit(result)`, and returns the result.
- `setOemUnlockAllowedByCarrier(Z[B)` (`.line 142-151`): requires the carrier permission and `enforceUserIsAdmin()`, then delegates the boolean and signature bytes to the backend.
- `setOemUnlockAllowedByUser(Z)` (`.line 172-200`): returns immediately for Monkey; otherwise requires admin and, under cleared Binder identity, requires all of:
  - `!hasUserRestriction("no_factory_reset", UserHandle.SYSTEM)`;
  - `!hasUserRestriction("no_moto_oem_unlock", UserHandle.SYSTEM)`;
  - `mOemLock.isOemUnlockAllowedByCarrier()`.

  It throws `SecurityException` with `Admin does not allow OEM unlock`, `Moto does not allow OEM unlock`, or `Carrier does not allow OEM unlock` on the respective failure. On success it calls `mOemLock.setOemUnlockAllowedByDevice(value)` and `setPersistentDataBlockOemUnlockAllowedBit(value)`.
- `enforceUserIsAdmin` in `device-OemLockService.smali` (`.line 279-287`) checks `UserManager.isUserAdmin(UserHandle.getCallingUserId())`; the calling user ID is captured before `Binder.clearCallingIdentity()`.
- `isOemUnlockAllowedByAdmin` and `isOemUnlockAllowerByMoto` (`.line 267-274`) are the two negated SYSTEM-user restriction checks used by the setter.

## Restriction state: base versus effective

The preference uses `hasBaseUserRestriction`, not the general effective-restriction query. In `device-UserManagerService.smali`:

- `hasBaseUserRestriction(String,int)` (source `.line 3824-3831`) checks `mBaseUserRestrictions` directly and returns the boolean stored for that user.
- `hasUserRestriction(String,int)` (`.line 3710-3715`) performs caller/profile checks and delegates to `UserManagerService$LocalService.hasUserRestriction`.
- `hasUserRestrictionOnAnyUser` (`.line 3721-3728`) iterates users and examines `getEffectiveUserRestrictions`.

`device-UserRestrictionsUtils.smali` `<clinit>` includes `no_factory_reset`, `no_oem_unlock`, and `no_moto_oem_unlock` in `USER_RESTRICTIONS`; includes `no_factory_reset` in `MAIN_USER_ONLY_RESTRICTIONS`; and includes `no_moto_oem_unlock` and `no_oem_unlock` in `IMMUTABLE_BY_OWNERS`. `restrictionsChanged` (`.line 952-958`) compares the named keys in old and new bundles.

`OemLockService` registers a `UserManagerInternal.UserRestrictionsListener` in its constructor (`device-OemLockService.smali`, constructor source `.line 87-88`). The listener's `onUserRestrictionsChanged` in `no-moto-references.txt` watches `no_factory_reset` and `no_moto_oem_unlock` through `UserRestrictionsUtils.restrictionsChanged`. This is a measured propagation hook; the complete listener body and the effective-restriction merge implementation were not needed to establish the preference formula and remain a follow-up bytecode item.

The Motorola DPMS extension provides a separate way for restrictions to be changed. `MotoEnterpriseExtension.smali`:

- `setUserRestrictionByMotoDpms` calls `checkCalling(...)`, obtains the calling user handle, and calls `setUserRestrictionByMotoDpmsInternal` (source `.line 202-205`).
- `setUserRestrictionByMotoDpmsInternal` validates the restriction, obtains an owner/active-admin identity, calls `enforceCanSetRestrictionByMotoDPMS`, and ultimately calls `extendedSetBackwardCompatibleUserRestriction` (`.line 230-265`).
- `resetUserRestrictionSetByMotoDpms` calls `checkCallingIsSystem()` (`.line 211-214`).

Therefore a Motorola enterprise/server-driven restriction update is a plausible way to change the grey state without root, but the exact caller allowlist in `checkCalling`/`enforceCanSetRestrictionByMotoDPMS` must be inspected before calling it exploitable by a particular app.

## Persistent state and the PDB fallback

`PersistentDataBlockLock` in `services-jar/classes2.dex` is the fallback backend. Its methods show the following measured behavior:

- `isOemUnlockAllowedByCarrier` (code `0x30e1a8`) returns the negation of `UserManager.hasUserRestriction("no_oem_unlock", UserHandle.SYSTEM)`.
- `isOemUnlockAllowedByDevice` (`0x30e1dc`) obtains the `persistent_data_block` service as `PersistentDataBlockManager` and returns `getOemUnlockEnabled()`; if the service is unavailable it logs and returns false.
- `setOemUnlockAllowedByDevice(Z)` (`0x30e2f8`) calls `PersistentDataBlockManager.setOemUnlockEnabled(value)` when the service is available.
- `setOemUnlockAllowedByCarrier(Z[B)` (`0x30e2a8`) uses `UserManager.setUserRestriction` for `no_oem_unlock` on `UserHandle.SYSTEM`; the supplied signature byte array is only logged as `Signature provided but is not being used`. It also has a branch to `disallowUnlockIfNotUnlocked`.
- `disallowUnlockIfNotUnlocked` (`0x30e258`) reads `getFlashLockState()` and, on the locked branch, calls `setOemUnlockEnabled(false)`.

The Binder implementation is `PersistentDataBlockService$1` in `device-PersistentDataBlockService-1.smali` and the outer class in `services-jar/classes2.dex`:

- `getOemUnlockEnabled` calls `enforceOemUnlockReadPermission` and then `doGetOemUnlockEnabled` (`.line 1228-1229`).
- `enforceOemUnlockReadPermission` in the outer class (`0x323e78`) accepts either `android.permission.READ_OEM_UNLOCK_STATE` or `android.permission.OEM_UNLOCK_STATE`.
- `enforceOemUnlockWritePermission` (`0x323ec8`) calls `Context.enforceCallingOrSelfPermission("android.permission.OEM_UNLOCK_STATE", "Can't modify OEM unlock state")`.
- `setOemUnlockEnabled(Z)` (`.line 1205-1223`) returns for Monkey, enforces write permission and admin, and only when the new value is true enforces `no_oem_unlock`, `no_moto_oem_unlock`, and `no_factory_reset`. It then calls `doSetOemUnlockEnabledLocked(value)` and `computeAndWriteDigestLocked()` under `mLock`.
- `enforceIsAdmin` (`0x323e34`) uses the calling user's admin check. `enforceUserRestriction` (`0x323f90`) calls the one-argument `UserManager.hasUserRestriction(String)` overload; unlike the OemLockService checks, it does not explicitly pass `UserHandle.SYSTEM`.
- For general PDB access, `PersistentDataBlockService$1.enforcePersistentDataBlockAccess` (`.line 1276-1279`) checks `android.permission.ACCESS_PDB_STATE`; if the caller lacks it, it calls `enforceUid(Binder.getCallingUid())`. The outer `enforceUid` code item (`0x323f2c`) compares `mAllowedUid`, contains the constant `0x7d0` (2000), and throws `SecurityException` with `Uid ... not allowed to access PDB`. This is a candidate privileged-UID path, not a measured grant to every system-UID process: initialization of `mAllowedUid` and the full boolean-overload semantics remain follow-up items. This general access check is distinct from the OEM setter's `OEM_UNLOCK_STATE` write check.
- `doSetOemUnlockEnabledLocked` (`0x323cf0`) obtains the block output channel, positions it using the block size/offset, writes a one-byte boolean through a `ByteBuffer`, forces and closes the channel. `getOemUnlockDataOffset` (`0x323978`) derives the OEM-unlock offset from the block size. The digest is rewritten after the write.
- `PersistentDataBlockService$InternalService.forceOemUnlockEnabled` (`0x3229e8`) directly takes `mLock`, calls the outer `doSetOemUnlockEnabledLocked` and `computeAndWriteDigestLocked`, and does not repeat the Binder permission/admin/restriction checks. `OemLockService.setPersistentDataBlockOemUnlockAllowedBit` invokes this internal API only when the selected backend is `PersistentDataBlockLock` (`device-OemLockService.smali`, `.line 257-262`).

A significant consequence is that `OemLockService$2.isOemUnlockAllowed` is not purely a read on the PDB fallback: its call to `setPersistentDataBlockOemUnlockAllowedBit` can reach `forceOemUnlockEnabled` and rewrite the persistent bit. The preference's `updateState` calls this API to set the checked state.

The separate Motorola service `MotoPersDataBlockService` publishes `"moto_pers_data_block"` (`MotoPersDataBlockService.smali`, `onStart`) and its Binder interface exposes CID/CLOGO data-block operations with `com.motorola.permission.READ_CID_BLOCK` and `com.motorola.permission.ACCESS_CLOGO_BLOCK` checks. It is not the `persistent_data_block` OEM-unlock-bit API and should not be confused with the fallback path above.

## Ranked candidate holes without root

Ranking is by strength of the bytecode evidence and plausibility of a non-root privileged caller, not by a device test.

1. **Internal PDB force-write reached from a read API — strong code evidence; exploitability conditional.** `isOemUnlockAllowed` computes and passes a value to `setPersistentDataBlockOemUnlockAllowedBit`, while `InternalService.forceOemUnlockEnabled` writes without the PDB Binder's permission/admin/restriction checks. A non-root app already holding a permitted read permission could therefore cause a persistent-state write through the OemLock Binder when the PDB fallback is selected. The caller still needs `READ_OEM_UNLOCK_STATE` or `OEM_UNLOCK_STATE`; an ordinary third-party app is not assumed to have either. The value written is the computed `carrier && device` result, not an arbitrary caller-supplied value.
2. **Restriction-scope mismatch between UI, OemLockService, and PDB — strong code evidence; impact inferred.** The UI checks base restrictions for the current user, the OemLockService setter checks effective restrictions for `UserHandle.SYSTEM`, and the PDB helper uses the one-argument current-user `hasUserRestriction` overload. An admin/system-privileged caller in a non-system user, or a restriction applied to only one of those scopes, can produce different authorization outcomes. This is a candidate bypass of the intended uniform policy, not proof that a particular device has such a restriction layout.
3. **Direct PDB `setOemUnlockEnabled(false)` skips all three restriction checks — strong code evidence; impact inferred.** The checks are inside `if (value != 0)`. A non-root admin holding `OEM_UNLOCK_STATE` can clear the persistent bit while `no_oem_unlock`, `no_moto_oem_unlock`, or `no_factory_reset` is active. This may be intentional fail-safe behavior, but it is a real authorization asymmetry: enabling is restriction-checked and disabling is not.
4. **Carrier/DPMS server-driven changes — measured APIs, conditional exploitability.** `setOemUnlockAllowedByCarrier` requires `MANAGE_CARRIER_OEM_UNLOCK_STATE` plus admin, and the PDB backend changes the SYSTEM `no_oem_unlock` restriction. The Moto DPMS extension can also update user restrictions after its caller/owner checks. A carrier service, Motorola service, device owner, or system app with the appropriate identity can therefore change the inputs to the grey-state formula without root. The exact set of callers and whether a given server app can set `no_moto_oem_unlock` remain to be verified.
5. **Vendor HAL path is a separate trust boundary — measured selection, incomplete hole analysis.** On a device with AIDL/HIDL HALs, the OemLockService path uses the vendor implementation instead of `PersistentDataBlockLock`. The PDB internal-write and PDB restriction-scope observations do not prove the same behavior in the HAL. Full `VendorLockAidl`/`VendorLockHidl` signature and carrier-state logic was not decompiled, so this is a gap rather than a confirmed additional hole.

Not candidate holes by themselves: the Monkey early returns, the `ro.boot.flash.locked` property read, and the separate Moto CID/CLOGO persistent-data service all have explicit guards or distinct purposes in the inspected bytecode.

## Gaps / follow-up bytecode

- No device properties, UID/permission dumps, restriction bundles, or HAL availability were queried; actual device state and the selected backend are unknown here.
- `RestrictedSwitchPreference.checkRestrictionAndSetDisabled` and `setDisabledByAdmin` are in Settings/settingslib code not supplied as smali. Their exact admin/enforced-restriction behavior is the remaining part of the visual grey-state explanation.
- The full `UserManagerService$LocalService.hasUserRestriction`, `RestrictionsSet`, and effective-restriction merge code was not decompiled. The base/effective distinction above is based on the actual called methods and fields.
- The complete `OemLockService$1.onUserRestrictionsChanged` body, `MotoEnterpriseExtension.checkCalling`/`enforceCanSetRestrictionByMotoDPMS`, and vendor HAL backend method bodies should be pulled for a complete server/caller exploit analysis.
- Native PDB partition layout, digest verification, and hardware-backed lock behavior were not validated; no claim is made that the persistent bit alone proves a bootloader unlock.

## Evidence index

- Preference: `OemUnlockPreferenceController.smali`, constructor, `enableOemUnlockPreference`, `isOemUnlockAllowedByUserAndCarrier`, `updateState`, `onPreferenceChange`, `onOemUnlockConfirmed`.
- OemLock service: `device-OemLockService.smali`, `getOemLock`, `enforceUserIsAdmin`, `setPersistentDataBlockOemUnlockAllowedBit`; `device-OemLockService-2.smali`, all `IOemLockService$Stub` implementation methods.
- Restrictions: `device-UserManagerService.smali`, `hasBaseUserRestriction`, `hasUserRestriction`, `hasUserRestrictionOnAnyUser`; `device-UserRestrictionsUtils.smali`, `<clinit>` and `restrictionsChanged`; `MotoEnterpriseExtension.smali`, `setUserRestrictionByMotoDpms` and `setUserRestrictionByMotoDpmsInternal`.
- PDB: `device-PersistentDataBlockService-1.smali`, `getOemUnlockEnabled`, `setOemUnlockEnabled`, `enforcePersistentDataBlockAccess`; `services-jar/classes2.dex`, `PersistentDataBlockLock`, `PersistentDataBlockService`, and `PersistentDataBlockService$InternalService` code items listed above.
- Binder permissions: `framework-jar/classes3.dex`, `IOemLockService$Stub` permission-enforcement methods and `<clinit>`.
