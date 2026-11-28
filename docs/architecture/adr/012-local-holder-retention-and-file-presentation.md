# ADR-012 — Holder-controlled retention and bounded file presentation

Status: Implemented and physically validated locally; integration pending.
Date: 2026-11-28.

## Decision

Reuse the pinned Stage4B/C/D engines and fully disclosed credential profile.
Retain the holder key in a locally controlled, scrypt/AES-GCM encrypted vault,
separate from exact signed credential export. Use authenticated file requests,
context-bound preview/consent and new key-binding proofs for each verifier.
Provide the actual Expo web holder/verifier workspace through a synthetic
loopback-only adapter; add credential access/export to existing requestor
navigation. Native access/share uses existing APIs; no unsupported native-key
or wallet capability is represented as implemented.

## Rationale and consequences

A downloaded credential alone cannot exercise its confirmation key. Separate
protected local custody makes later independent holder sessions possible without
issuer signing keys or private Cvera infrastructure. No new production wallet,
verifier-registration service, proprietary credential or parallel verifier is
needed. The vault is software protection, not hardware custody/universal recovery.
File transport is a bounded OpenID4VP-aligned subset, not a full protocol server.
Local verifier locking/replay retention is not distributed lifecycle assurance.
Physical-device acceptance remains mandatory before full Stage4E acceptance.

See the [architecture, security, normative mapping and infrastructure assessment](../stage4e-credential-export-independent-reuse.md)
and [validation scorecard](../../validation/stage4e/acceptance.json).

## Physical-device compatibility refinement

Physical iOS27 testing exposed the existing Expo54 host's missing scene lifecycle.
A single-window scene delegate attaches its existing window and forwards URL,
user-activity and lifecycle callbacks to the existing app delegate. The prebuild
plugin refuses competing scene ownership. This does not introduce a new holder
key store, credential profile, authentication path or React root.

The offline acceptance build uses a separate bundle identity. Its Metro guard
excludes dotenv contexts only when the explicit synthetic-device flag is enabled;
Expo's development virtual environment otherwise loads local overrides despite
`EXPO_NO_DOTENV`. Application transport is intercepted before navigation mounts
and never delegates to private APIs. Physical signing/installation succeeded;
completed UI/export acceptance and limitations are tracked in the [device progress record](../../validation/stage4e/physical-device-progress.json).
