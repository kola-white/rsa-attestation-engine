# Stage 4E AC-19 — physical iPhone acceptance

This runbook reconciles the existing native acceptance gate with the actual
supported platform. Preparation and compilation are not physical-device PASS.
No production account, record, trust publication or private API is used.

## Preparation and execution history

- Branch started at `f19bf7491a6a35ebba3733340e81b37207df65e5`.
- Main/origin remain `550125e99fa583b6b38c74d5d2d40c40b36b9072`.
- USB device independently detected: physical iPhone19,3, iOS27.2.1, paired/wired.
  Personal device name and UDID are retained only in private local tooling logs.
- Developer Mode initially disabled; subsequently independently reported enabled.
  Codex did not toggle it or enter the device passcode.
- Installed Xcode26.6/17F113 has iOS26.5 SDK. An unsigned native build succeeded.
- Developer image mounting fails with `0xe800010f`, missing image variant for this
  hardware. Apple's supported first-launch/component update completed successfully
  and reports no newer components for17F113; one recheck confirms the same failure.
- Apple lists Xcode27.2 with iOS27.2 SDK/device support. An owner-authenticated
  update is required; do not downgrade the phone or use third-party developer images.
- Update observed: Xcode27.2/27B52 is now installed and the targeted device-service
  query succeeds; the earlier image-mount incompatibility is resolved.
- Owner selected the development team. A valid development certificate and both
  app/runner provisioning profiles were independently confirmed; device registration
  succeeded. No private signing key or Apple account token was exported.
- The new SDK rejects a pod resource target below iOS15.0. The test build uses
  `IPHONEOS_DEPLOYMENT_TARGET=15.1`, matching the app's existing minimum.
- Signed app and UI-test builds passed. Both bundles passed strict codesign
  verification. The dedicated synthetic app was installed on the physical iPhone.
- Actual physical XCTest startup initially exposed the missing single-window
  scene lifecycle required by SDK27. A scene bridge now attaches the existing
  Expo window and forwards URL/user-activity and lifecycle events. It creates no
  second React root, authentication path or credential engine. A real app console
  confirmed scene connection and handling of the development URL; the app reached
  the foreground. The prebuild plugin rejects a competing scene configuration.
- Physical startup then correctly failed closed on an inconsistent fixture origin:
  Expo's development `virtual/env` module loaded `.env.local` despite
  `EXPO_NO_DOTENV`. The explicit device-harness Metro configuration now excludes
  dotenv contexts. A regenerated iOS bundle confirms their absence; API/auth
  inputs are explicitly synthetic. Normal Metro configuration is preserved.
- The device was subsequently disconnected. CoreDevice still reports paired and
  Developer Mode enabled, but its development tunnel is unavailable. Wireless
  discovery/reconnection is being assessed without resetting pairing, modifying
  certificates, changing network settings or collecting personal-device content.
- Native UI acceptance, share cancellation/accessibility and actual recipient byte
  integrity remain **pending**. Successful signing/install and helper self-checks
  do not establish these outcomes. Interrupted/failed startup runs are retained
  privately rather than counted as passed acceptance tests.

Sources: [Apple Xcode compatibility](https://developer.apple.com/xcode/system-requirements),
[Developer Mode](https://developer.apple.com/documentation/xcode/enabling-developer-mode-on-a-device),
[device-support updates](https://developer.apple.com/documentation/xcode/downloading-and-installing-additional-xcode-components),
[development signing](https://developer.apple.com/documentation/xcode/running-your-app-on-simulated-or-physical-devices).

## Isolated environment and deployment

`prepare-device.mjs` creates a fresh private synthetic fixture, verifies its signed
credential with the existing Stage4D engine, and stores exact expected bytes and
non-secret fingerprints. The phone receives the signed credential and test-only
local account values, **not** the holder private key or issuer signing keys.
Fixtures and raw JWTs are not committed. Existing production and protected records
are never queried or mutated. Synthetic identities use `example.invalid`.

The debug-only `Stage4EDeviceAcceptance` wrapper injects a test AuthContext and
intercepts every application fetch. The only supported origin is
`https://stage4e-device.invalid`; transport responses are in-process fixtures.
Other URLs and writes fail without delegating to real fetch. Fixture setup occurs
before requestor navigation mounts. With missing fixture, invalid configuration
or a release build, the wrapper fails closed instead of mounting production auth.
This is a UI acceptance environment, **not** a replacement for the real backend
ownership/authorization integration tests already passed.

Use the actual RequestorNavigator, request list/detail, CredentialScreen and iOS
share handler. Controlled account-switch, unavailable and share-failure controls
are confined to the synthetic debug wrapper. They do not grant production roles.
Production authentication/storage remains unchanged when the flag is absent.

A generated **separate** app bundle is `app.cvera.stage4e-acceptance`, display name
**Cvera Stage4E Test**. It must not overwrite the existing `app.cvera.mvp-dev` app,
read its keychain or alter personal data. `prepare-xcuitest.rb` copies the native
project under an ignored generated path; original native project/plist are kept.
Existing CocoaPods/xcodeproj supplies tooling; no new automation framework/MCP.

Operator preparation (Codex executes; not owner engineering work):

```bash
node interoperability/stage4e/prepare-device.mjs /private/tmp/cvera-stage4e-physical-NEW
GEM_HOME=/path/to/existing/cocoapods/libexec ruby interoperability/stage4e/prepare-xcuitest.rb
python3 interoperability/stage4e/start-device-metro.py /private/tmp/cvera-stage4e-physical-NEW
```

The generator refuses overwrites. The Metro launcher disables dotenv, Expo
telemetry and Expo online services, clears transform caches and excludes local
dotenv contexts through the guarded Metro configuration; JS bundle delivery is local LAN only, without
an Expo tunnel. Application API behavior remains offline. No holder vault or
private signing key is served. A phone local-network permission prompt, if shown,
is an owner-controlled security action; no unrelated settings are changed.

After compatible Xcode/device support and owner-selected signing are available,
Codex performs a signed Debug build and install, launches the validated synthetic
bundle and runs the dedicated physical test target. Use the selected Apple team
only for local development provisioning, never App Store distribution or genuine
credential signing. Do not bypass device signing, trust or Developer Mode gates.
Capture the exact command, source SHA, bundle hash, fixture hash, device model/OS,
Xcode version and `.xcresult` in private local evidence. Export only sanitized
results and screenshots of the synthetic app. Use
`-collect-test-diagnostics never` to avoid device-wide diagnostic collection.
Avoid capturing share-sheet contact
suggestions, personal apps or device-wide state.

## Native artifact export and independent receipt

Web export remains an exact-byte download. On iOS the actual signed artifact is
written to a uniquely named private cache `.sd-jwt` file and shared through the
native `Share` URL API. Cancellation, success and failure clean up the temporary
file. The underlying credential/vault remain unchanged. Android's existing text
sharing is not being claimed physically accepted by this iPhone run.

Native sharing tests must distinguish OS handoff from actual recipient receipt.
Use AirDrop only to the owner's Mac, or another explicitly approved compatible
local recipient; never choose suggested personal contacts. Codex can automate
navigation/dismissal where supported; owner security confirmation or AirDrop
acceptance is requested only if actually needed. Do not use the personal clipboard
as a substitute for native file delivery.

Codex verifies the **explicitly received test file**, without scanning personal
Downloads contents. The command compares exact bytes, computes SHA256 and runs
both existing independent verifiers. It does not trim newlines or normalize data:

```bash
node interoperability/stage4e/verify-device-artifact.mjs /private/tmp/cvera-stage4e-physical-NEW /exact/received/cvera-credential-TEST.sd-jwt /path/to/trust-verify
```

Byte equality and signature validity do not assert current complete verification.
If the fixture's authority/status is stale by receipt time, report that dimension
separately rather than overriding the900-second policy. No reissuance occurs
during an individual export/receipt check. Test helper self-checks are never
recorded as physical receipt evidence.

## AC-19 matrix and physical evidence

| Requirement | Physical procedure and expected result | Evidence required |
| --- | --- | --- |
| Native navigation/discoverability | Owner session → Synthetic Example Employer → View issued credential → Your portable credential | Real iPhone XCUITest or owner observation; synthetic app screenshot |
| Authorized access/inspection | Owner sees issued signed content, issuer/profile/time fields and issuance-versus-verification explanation | Actual screen; local audit credential-success count |
| Export/sharing | Native sheet offers the `.sd-jwt` file; deliver only to the intended local recipient | Native action plus real received file, not mocked Share result |
| Cancellation | Dismiss share sheet; “Export cancelled. Credential unchanged.”; export remains available | Physical native dismissal and app result |
| Received byte integrity | Received bytes equal prepared signed credential; independent Go/JS agree on applicable integrity outcome | Fingerprint and sanitized verifier receipt |
| Accessibility | Native contrast/hit-region/description/clipping audit; check usable text/controls and app-scoped large-text behavior | Physical XCUITest results; any human observation clearly attributed |
| Error/unavailable | Controlled service-unavailable and native share failure show actionable error, no stale credential/export success | Actual native error states, explicitly identified as fault injection |
| Session/access boundaries | Switch to Other account while credential open; no owner artifact/export. Sign out clears view. Owner session restores access | Actual physical UI transitions, audit; backend ownership tests remain separate |
| Holder authorization/presentation | Current native support is access and intentional export; bound key/proof client remains the independently controlled Mac/Node holder | Confirm no key on phone and no unsupported native signing controls; no claim of native wallet or mobile proof generation |
| Regression | Restore normal fixture; original signed bytes unchanged; predecessor security semantics remain intact | Fixture hash, applicable unit/interoperability results |

Native holder custody, native key-bound presentation and Android physical-device
acceptance are not silently inferred. The selected Stage4E architecture uses the
independently executable holder client; the iPhone is a credential access/export
surface. Do not describe file possession as key possession or share-sheet consent
as authenticated verifier-presentation consent. If the owner requires native
holder-bound generation as an additional capability, escalate that requirement
rather than marking it tested here.

`tests/native/Stage4EDeviceUITests.swift` covers real native navigation, inspection,
account switch/sign-out, controlled unavailable/share-error behavior, share
cancellation and native accessibility audit. It only targets the synthetic bundle.
Actual OS recipient delivery and human usability observations remain separate
unless supported by observed physical automation. XCTest compilation is not a
physical test result. Simulator/browser evidence does not close this matrix.

## Minimal owner interaction once installed and automation-ready

1. Keep the iPhone unlocked and connected by USB or a verified Xcode wireless
   development connection; approve only development/test-app
   security prompts that Codex identifies.
2. If recipient delivery cannot be completed safely by automation, in **Cvera
   Stage4E Test**, choose **Export signed credential**, then AirDrop only to your
   Mac. Accept the test file on the Mac if prompted.
3. Confirm whether the displayed claim, controls and explanatory text are readable
   and clear. If VoiceOver is already used, report its behavior; do not change
   unrelated accessibility/device settings for the test.

Codex handles navigation automation, artifacts, digest verification, failure
reconciliation, test repeats and evidence recording. No engineering commands or
production login are delegated to the owner.

## Stop and completion conditions

Stop on unsupported developer image, invalid signing, missing fixture, production
network attempt, wrong app identity, byte mismatch, stale owner data after a
session switch, misleading success or unexpected personal-data access. Do not
silently bypass security gates. Fix bounded app defects, rerun affected tests and
repeat the failed physical checks. Never mark evidence PASS before it exists.

Completion rule: AC-19 remains PARTIAL until every applicable physical requirement is reconciled.
Only then update all21 functional criteria and commit actual sanitized device
results. Remote push, PR, merge, deployment and Stage4F remain unauthorized.

## Wireless reconnection (existing pairing only)

Use CoreDevice and bounded Bonjour development-service discovery. Read existing
pairing metadata through `devicectl`, never export pairing secrets. A direct IP
must come from the owner/device, not address guessing or subnet scanning.
Current investigation found the pair intact but no tunnel, no advertised
endpoint and no reachability to the owner-supplied address. The Mac's network
changed since USB validation. This is a transport blocker, not evidence that
signing must be repeated. Do not reset pairing, revoke certificates, disable
security controls or modify access-point settings.

### Installed Xcode27.2 procedure (supersedes legacy IP-menu advice)

Independently confirmed Xcode27.2/27B52, Device Hub27.2/255.31.3 and
`devicectl`651.32. Device Hub is bundled at
`/Applications/Xcode.app/Contents/Applications/DeviceHub.app`.
The earlier Devices and Simulators / Connect via IP Address instructions came
from legacy Apple help and do not match this installed interface.

The installed CLI exposes `manage pair --device` for discovered devices; there
is no documented `connect --ip` command. Read-only use of the hotspot address
returns device-not-found1000; an attempt with `manage pair` and that address
also returns1000. Pairing/reconnecting by the existing known CoreDevice identifier
returns connection error4000. Existing pairing metadata remains `paired`, with
`tunnelState=unavailable`; no unpair/reset was performed.

Hotspot gateway ICMP and development TCP62078 are reachable. This establishes
network reachability, not a trusted CoreDevice session. No physical acceptance
result is inferred from it.

The current [Apple Device Hub instructions](https://developer.apple.com/documentation/xcode/managing-your-simulated-and-physical-devices-in-device-hub)
and [Xcode27 release notes](https://developer.apple.com/documentation/xcode-release-notes/xcode-27-release-notes)
specify **+ → Pair Nearby Device…**, select the iPhone device type and follow
the sheet's device-specific instructions. Approve local discovery if prompted;
complete the PIN/trust step only between the intended Mac and iPhone. Do not
remove/unpair the existing device. The phone's iOS27.2.1 meets the documented
iOS27 minimum for wireless pairing. Apple documents a shared Wi-Fi network;
hotspot gateway reachability alone does not establish discovery compatibility.

macOS Accessibility automation is not enabled. Therefore the Device Hub pairing
sheet and any required device security confirmations are an owner-controlled
boundary. There is no supported CLI-only force-connect-by-IP procedure exposed
by this installed `devicectl`. Once the device becomes available, Codex resumes
the existing isolated native test plan. No certificate or provisioning reset is
needed. The test deep link must use the Mac's current hotspot address.

## Final physical automation — PASS, recipient check pending

The final physical run10 completed on2026-11-28: **3 tests PASS, zero failures,
zero skips**, 158.661seconds of tests (161.437seconds total test operation).
The real iPhone18ProMax/iOS27.2.1 used the existing paired `localNetwork` TCP
tunnel; this was not a simulator or browser result.

Passed: native navigation/issued-artifact inspection, live other-account and
signed-out access boundaries, controlled service unavailable/native share error,
real iOS27 share-popover cancellation, and contrast/hit-region/description/
clipping/Dynamic Type audits at both the credential and export-control positions.
No audit issue handler filters/suppresses findings. Tests wait for the transient
Metro development banner to clear before assessing the product. Native screenshot
review additionally caught title overlap; the credential route now uses a normal
navigation title and automatic scroll insets. The corrected screenshot was
visually inspected. Earlier failed/interrupted attempts remain in the ledger.

- [Physical credential inspection](physical-ios-credential.png)
- [Accessibility at the export controls](physical-ios-export-accessibility.png)
- [Real native share cancellation](physical-ios-share-cancelled.png)
- [Sanitized device progress and evidence](physical-device-progress.json)

Only explicit app screenshots after share-sheet dismissal are committed. Recipient
suggestions, raw XCTest diagnostics, device IDs, profiles and private keys are
not publication artifacts. One cached file from the earlier interrupted failed
share test remained in this isolated app; normal successful cancellation removes
the new file in `finally`. Abrupt app termination can leave a private cache file
until OS eviction, so cleanup is not an abrupt-termination guarantee.

**Remaining human boundary:** actual recipient delivery and received-file hash/
signature reconciliation. Apple documents that Personal Hotspot must be
[disconnected for AirDrop](https://support.apple.com/en-us/119857); finish native
automation first, keep the loaded synthetic app open, transfer only to the owner's
Mac, then reconnect as needed. Do not interpret a share callback, expected source
file, UI screenshot or helper self-check as proof of recipient-byte integrity.
The same signed artifact is retained even if its temporal/status evidence ages;
report current trust dimensions separately, without relaxing900-second policy.

The actual Node20 affected validation is48 client +4 requestor-review UI +10
credential/native-config tests, zero failures, Expo TypeScript zero diagnostics.
Backend/crypto/profile/publisher files are unchanged; existing recorded backend
and interoperability results remain predecessor evidence rather than newly
executed physical tests.

## Files-first handoff after hotspot interruption

Owner observation: disconnecting Personal Hotspot interrupted the development
app. This does not change the preserved run10 result (3/3 PASS), but no recipient
success is inferred. Reconnection independently confirmed the same paired phone,
Metro HTTP200 and unchanged signed fixture fingerprint. No new credential, vault,
account or request was generated. The API is the existing in-process offline
transport, not a network service requiring restart.

`testPrepareFilesHandoff` is an operational navigation helper, separate from the
three functional acceptance methods. It restores the same credential and leaves
**Export signed credential** visible. It stops before personal Files/destination
UI. The development-client URL at this hotspot is
`exp+cvera-stage4e-test://expo-development-client/?url=http%3A%2F%2F172.20.10.2%3A8081`;
use the Mac's actual current address after another network change.

1. Keep Personal Hotspot connected. In **Cvera Stage4E Test**, choose
   **Export signed credential → Save to Files**.
2. Choose a local folder you control and **Save**; preserve the `.sd-jwt` format.
   Confirm the file appears in **Files** before disconnecting the hotspot.
3. Transfer the saved file using **Files → Share → AirDrop** to the intended Mac.
   Cvera/Metro no longer participates. Reconnect the hotspot afterward as needed.
4. Supply the received filename/path for Codex's exact-byte and independent
   Go/JS verification. Record actual owner readability feedback separately.

A share callback or saved-file claim alone does not close received-byte integrity.
Neither the prior direct-AirDrop interruption nor this operational handoff resets
or invalidates the existing successful functional tests.

## Completed acceptance and owner reconciliation

The earlier pending sections are chronological history. Final run13 passed all
**four** functional native tests, zero failures/skips,196.175seconds. It preserves
the original three tests and adds actual Refresh request-count validation.
Source/diagnostic12 and final13 each prove exactly one additional successful
credential retrieval per Refresh tap. Export remains available; no reissuance or
credential mutation occurs. Current UI has no completion acknowledgement when
data is unchanged. Record that minor UX observation without claiming the owner's
historical tap was independently observed or that retrieval failure was reproduced.

The owner clarified that direct **Export signed credential → AirDrop → Mac
Downloads** succeeded; **Files-first was not the actual completed route**. It is
a prepared fallback for interrupted development connectivity, not acceptance
provenance. The received file matches the original bytes and public-only holder
JWK. Independent Go/JS agree on signature VALID, temporal INVALID, authority/status
UNKNOWN and overall REJECTED for the aged synthetic fixture. No freshness policy
was weakened and no artifact regenerated to manufacture a positive result.

The owner explicitly confirmed readable/usable text and successful Export,
View credential and Back. Functional AC-19 PASS is separate from UX findings.
All21 local functional criteria now PASS within the authorized scope. Integration,
remote CI, production deployment, genuine activation and DONE DONE remain separate.

Reproduce final native functional checks using the generated signed test workspace
and current paired device, preserving the existing fixture:

```bash
xcodebuild test-without-building \
  -xctestrun /private/tmp/cvera-stage4e-physical-tests-build/Build/Products/Stage4EPhysical-device-ready.xctestrun \
  -destination 'id=<CURRENT_PAIRED_DEVICE_UDID>' \
  -resultBundlePath /private/tmp/cvera-stage4e-NEW.xcresult \
  -collect-test-diagnostics never \
  -skip-testing:Stage4EDeviceUITests/Stage4EDeviceUITests/testPrepareFilesHandoff
```

The UDID is intentionally absent from committed evidence. Use the actual pairing;
never guess or substitute a simulator. New result paths avoid overwriting prior
runs. The operational handoff helper is separately recorded, not counted as a
fifth functional acceptance test.
