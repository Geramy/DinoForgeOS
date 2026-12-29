# Research: Motorola server rerouting and OEM unlocking

## Verdict

**A simulated Motorola server returning a generic “Yes” is not sufficient by itself, but server rerouting is a plausible OEM-unlock path.** The local `Paks.apk` artifact contains a concrete Motorola server flow that can clear the `no_moto_oem_unlock` user restriction. It does **not** establish that the bootloader itself was unlocked, and no server simulation or device trial has been performed in this research run.

The precise conclusion is therefore:

- **Rerouting can enable OEM unlocking only when it exercises the actual PAKS/MotoSafe request and response handler, and that handler persists the resulting state.**
- A correctly shaped `blocklist/status` response with `blocklisted:false` and `oemUnlockable:true` can cause PAKS to set `no_moto_oem_unlock` to false (clear the restriction), subject to the FRP/state conditions described below.
- Clearing that restriction makes the OEM-unlock operation eligible; it is not equivalent to a fastboot `oem unlock` operation or to `ro.boot.flash.locked=0`.
- A literal `Yes`, an unrelated endpoint, or a response that changes only a settings value is not evidence of OEM unlocking.

## Findings: existing implementations before any new experiment

### 1. PAKS contains the relevant server-to-restriction flow

The strongest new local evidence is `/tmp/moto-oem/Paks.apk`. Its `classes.dex` was inspected and decompiled for this run; the original APK remains the source artifact.

- The Retrofit base URL is **`https://motpaks.com/v4/api/paks/`** (`q4.c` and `g4.b`).
- The API interface `q4.b` declares **`@f("blocklist/status")`** (GET) for blocklist status. Together with the base URL, the effective endpoint is:
  **`https://motpaks.com/v4/api/paks/blocklist/status`**.
- The method accepts query parameters `jwsRequired`, `imei`, optional `imei2`, `locale`, and `paksVersion`. `GetBlocklistStatusJobService` calls it with `jwsRequired=true` and the hard-coded version string `05.01.025`; the IMEI/locale values come from device helpers.
- The response model `com.motorola.paks.remote.api.blockliststatus.b` has JSON fields **`blocklisted`**, **`reversible`**, **`oemUnlockable`**, **`vpnConfigurable`**, **`guardPeriodExpired`**, **`lockMessage`**, and **`error`**. Thus the expected affirmative is a structured response, not a bare `Yes`.
- `l3.b` (`BlocklistCheckState.handleBlocklistCheckResponse`) handles a non-blocklisted response. When `guardPeriodExpired` is false, it calls `k(!oemUnlockable)` and returns. `l3.g` (`ReversibleLockedState`) also calls `k(!oemUnlockable)` for a non-blocklisted response.
- `l3.a.k(boolean)` calls `updateOemUnlockRestriction` and then `UserRestrictionsHandler.f(boolean)`. `com.motorola.paks.utils.s` implements that handler. When the argument is false (the `oemUnlockable=true` case), it records `userrestrictionsserverclearance/oemunlock=true`; when FRP is inactive it calls `OemUnlockSettings` to update the restriction.
- `com.motorola.paks.utils.o` (`OemUnlockSettings`) reflectively obtains `UserManager.DISALLOW_MOTO_OEM_UNLOCK` and invokes `UserManager.setUserRestriction(...)` for the applicable users. The framework artifacts independently identify that restriction as `no_moto_oem_unlock`.
- Important condition: `UserRestrictionsHandler.f(boolean)` logs **“FRP is active. Skipping OEM unlock restriction”** and takes a different branch when FRP is active. A server response does not clear the restriction on that branch.
- `h3.b` (`DeviceUnlockerCallback`) only logs “Unlocking device” and invokes a Parcelable callback. It is not itself the persistent write; the write is in the restriction handler above.
- The PAKS client also contains a JWS-signing interceptor, DNS-over-HTTPS use (`dns.google`), and server-trust related code. These are reasons to capture the actual exchange rather than assuming a simple DNS rewrite is sufficient.

No PAKS call to `OemLockService.setOemUnlockAllowedByCarrier` was found in the decompiled PAKS sources. The demonstrated PAKS path is therefore a **UserManager restriction update**, not proof of a carrier-HAL or persistent-data-block update.

### 2. Framework OEM-lock implementation

- `OemUnlockPreferenceController.smali` shows the Settings UI calling `OemLockManager` methods such as `isOemUnlockAllowedByCarrier`, `setOemUnlockAllowedByUser`, and `isDeviceOemUnlocked`. Its eligibility check reads both `no_factory_reset` and `no_moto_oem_unlock` through `UserManager.hasBaseUserRestriction`. This is a client of the lock service, not a Motorola HTTP response handler.
- `device-OemLockService.smali` selects a vendor AIDL/HIDL lock or `PersistentDataBlockLock`. `isOemUnlockAllowerByMoto()` returns the negation of `UserManager.hasUserRestriction("no_moto_oem_unlock", SYSTEM)`. Its persistent-bit helper calls `PersistentDataBlockManagerInternal.forceOemUnlockEnabled` only for the persistent-data-block implementation.
- `device-OemLockService-2.smali` exposes Binder methods `setOemUnlockAllowedByCarrier(boolean, byte[])`, `setOemUnlockAllowedByUser(boolean)`, and `isDeviceOemUnlocked()`. The user setter checks admin, Motorola, and carrier permission before calling `setOemUnlockAllowedByDevice` and updating the persistent bit. `isDeviceOemUnlocked()` reads `ro.boot.flash.locked` and treats the string `0` as unlocked.
- `device-PersistentDataBlockService-1.smali` implements `setOemUnlockEnabled(Z)`. When enabling, it enforces `no_oem_unlock`, `no_moto_oem_unlock`, and `no_factory_reset`; it then writes the OEM-unlock bit and digest. Its dump output separately reports OEM unlock state, bootloader lock state, and verified-boot state. This supports the distinction between an eligibility restriction and the persistent/bootloader state.
- `MotoEnterpriseExtension.smali` contains Motorola device-policy restriction APIs, including `setUserRestriction`, `setUserRestrictionByMotoDpms`, and Motorola OEM-config package/signature checks. The inspected file does not contain a Motorola server endpoint or a direct `no_moto_oem_unlock` write.
- String inspection of `enterprise-dex/moto-enterprise.dex`, `moto-enterprise-internal.dex`, and `service-moto-enterprise.dex` found server/proxy and SIM-unlock symbols (including `MotoProxySocketServer`, `FAILED_TO_UNLOCK`, and `SERVER_ERROR`), but no extracted `no_moto_oem_unlock` string or Motorola OEM-unlock HTTP endpoint. This is a limited negative result, not proof that those DEX files lack the flow.

## Inferences

1. **The rerouting hypothesis is technically plausible.** PAKS has an actual network response model and a response handler that updates `no_moto_oem_unlock`; the framework then consults that restriction when deciding whether OEM unlock is allowed.
2. **A generic affirmative response is not enough.** The local implementation expects the PAKS endpoint and JSON fields, and its state machine has additional conditions (`blocklisted`, `guardPeriodExpired`, FRP, and current PAKS state).
3. **Clearing `no_moto_oem_unlock` is only one part of unlocking.** The framework separately exposes carrier/device allowance, persistent-data-block state, and the bootloader property `ro.boot.flash.locked`. No local artifact proves that an HTTP response alone performs the fastboot unlock.
4. **The safest interpretation of a successful experiment is “server-driven restriction cleared,” not “bootloader unlocked,” unless bootloader state is independently observed.**
5. The earlier settings-only concern remains valid for an unvalidated mock: if a mock changes `oem_unlock_allowed` but does not execute the PAKS restriction handler, it does not demonstrate the Motorola flow.

## Gaps

- No server simulation, ADB mutation, reboot, fastboot mutation, or concurrent device trial was performed in this run.
- No live captured request/response, device baseline, or after-trial state was available. The JSON schema and endpoint above come from the local APK, not a captured Motorola server exchange.
- The provenance and build match between `Paks.apk` and the phone were not established. The job service contains PAKS version `05.01.025`; the installed phone version may differ.
- Device model/build, carrier, current FRP state, current PAKS state, and current bootloader state were not verified.
- The exact TLS certificate/pinning behavior and whether the phone uses the artifact’s DNS-over-HTTPS path remain unverified.
- The enterprise DEX files were inspected through strings, not fully decompiled; no endpoint was recovered from them.
- Public sources listed below are retained citation targets from the earlier note and were not fetched in this run. The verdict relies on local artifacts.

## Safe experimental design (no device mutations)

Use one device and the existing host-side rerouting harness, if available. Do not issue ADB mutations, reboots, or concurrent trials. Let the phone come online naturally.

1. Record read-only baselines, for example:
   - `adb shell getprop ro.boot.verifiedbootstate`
   - `adb shell getprop ro.boot.flash.locked`
   - `adb shell settings get global oem_unlock_allowed`
   - `adb shell settings get global no_moto_oem_unlock` (diagnostic only; this key may be absent because the restriction is a UserManager restriction)
   - `adb shell dumpsys user` and `adb logcat -d`, looking for `no_moto_oem_unlock`, PAKS, MotoSafe, and blocklist messages.
   - If the persistent-data-block dump service is available, use its read-only dump to record OEM unlock, bootloader lock, verified-boot, and FRP state.
2. Capture the actual request and response. Verify the hostname, SNI/TLS trust, HTTP method, query parameters, PAKS version, and any JWS/DNS-over-HTTPS behavior. Do not assume that changing DNS alone reaches the mock.
3. For the PAKS `BlocklistCheckState` path, use a mock response matching the artifact schema, for example:
   ```json
   {
     "blocklisted": false,
     "reversible": false,
     "oemUnlockable": true,
     "vpnConfigurable": false,
     "guardPeriodExpired": false,
     "lockMessage": "",
     "error": ""
   }
   ```
   This is a candidate derived from the DEX annotations, not a captured live response. Preserve the original request parameters and use the exact endpoint `https://motpaks.com/v4/api/paks/blocklist/status`.
4. Confirm before the trial that FRP is inactive; otherwise the artifact explicitly skips the OEM-unlock restriction update. Do not change FRP or any other device state to make the experiment pass.
5. After the phone comes online, repeat only read-only commands and inspect logs for the matching request, response parsing, `updateOemUnlockRestriction`, and `Set OEM restriction` messages.
6. Interpret the result conservatively:
   - Matching request plus cleared `no_moto_oem_unlock`: evidence of a server-driven eligibility change, not yet a bootloader unlock.
   - Restriction cleared but `ro.boot.flash.locked` remains `1`: OEM unlock is allowed, but the bootloader is still locked; a separate authorized fastboot operation would be required.
   - No matching request: the mock did not exercise the required flow; investigate TLS, DNS-over-HTTPS, endpoint, PAKS state, and version.
   - `oemUnlockable:true` but restriction unchanged: check FRP, response fields, signature/trust failures, and logs before drawing a conclusion.
   - Any reboot-dependent confirmation requires separate authorization; do not reboot under the current constraint.

## Sources

- `/tmp/moto-oem/Paks.apk` — original local artifact; PAKS endpoint, response model, state machine, JWS/DNS code, and UserManager restriction writer inspected via its DEX/decompiled classes.
- `/tmp/moto-oem/OemUnlockPreferenceController.smali` — Settings client and `no_moto_oem_unlock` eligibility check.
- `/tmp/moto-oem/device-OemLockService.smali` — Motorola restriction check and lock implementation selection.
- `/tmp/moto-oem/device-OemLockService-2.smali` — Binder OEM-lock operations and `ro.boot.flash.locked` reader.
- `/tmp/moto-oem/device-PersistentDataBlockService-1.smali` — persistent OEM-unlock bit, restrictions, digest, and state dump.
- `/tmp/moto-oem/MotoEnterpriseExtension.smali` — Motorola enterprise restriction APIs.
- `/tmp/moto-oem/enterprise-dex/*.dex` — limited string inspection of enterprise/server-related implementations.
- Retained public background citation targets (not fetched here): [Motorola bootloader-unlock support article](https://support.motorola.com/us/solution/articles/000179439-how-do-i-unlock-the-bootloader-on-my-motorola-device/), [AOSP Settings.java](https://android.googlesource.com/platform/frameworks/base/+/refs/heads/master/core/java/android/provider/Settings.java), and [AOSP fastboot tree](https://android.googlesource.com/platform/system/core/+/refs/heads/master/fastboot/).
