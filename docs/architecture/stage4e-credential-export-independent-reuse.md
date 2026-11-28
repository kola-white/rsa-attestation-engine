# Stage 4E — Credential export, presentation and independent reuse

Baseline: `550125e99fa583b6b38c74d5d2d40c40b36b9072` (PR #154).
Local synthetic implementation only. No push, PR, deployment, genuine issuance,
production trust activation, database migration or Stage 4F work is authorized.
See the [individual acceptance evidence](../validation/stage4e/acceptance.json).
Physical iPhone acceptance is complete within the authorized synthetic scope:
21/21 local functional criteria PASS. Integration/release closure remains separate.

## Architecture and reuse

Stage 4B still owns credential verification, Stage 4C reciprocal authentication
and holder proof, and Stage 4D authenticated authority/status consumption. Stage
4E composes those engines; UI components do not implement a second verifier.
The supported profile remains fully disclosed SD-JWT VC draft-18, RSA/RS256,
RFC 9901 key binding, and OAuth Token Status List draft-21. No format upgrade.

```mermaid
flowchart TB
  subgraph Issuance["Synthetic issuance session — ends before reuse"]
    A["One authenticated synthetic attestation"] --> I["One signed credential; issuer checks holder possession proof"]
  end
  subgraph Holder["Holder-controlled local boundary"]
    K["Encrypted local holder vault; passphrase via stdin"]
    C["Retained signed credential"] --> E["Export exact dc+sd-jwt bytes"]
    Q["Pinned verifier identity, permission and signed request"] --> P["Authenticate; evaluate trust; preview entire disclosure"]
    E --> P
    P --> U["Explicit context-bound consent, or cancel"]
    K --> U
    U --> B["New audience and challenge-bound presentation"]
  end
  I --> C
  subgraph Public["Explicit public trust inputs — no private database"]
    T["Configured anchor and policy; authenticated authority and status"]
  end
  T --> P
  subgraph Independent["Independent recipient boundary — no Cvera account"]
    V1["Verifier A: independent Go and JavaScript evaluation"]
    V2["Verifier B: distinct identity and challenge"]
    R["Machine results and human explanations"]
    V1 --> R
    V2 --> R
  end
  B --> V1
  B --> V2
  T --> V1
  T --> V2
```

The same credential is used in distinct presentations, not the same presentation
sent to two recipients. GOOD-to-REVOKED changes authenticated status evidence,
not the retained credential. Signature validity remains independently reportable.
Synthetic authority is authenticated against explicitly synthetic anchors, never
promoted to genuine authority. The synthetic attestation records a signed claim
hash; it does not establish real-world employer delegation.

## Holder-key control and compatibility

Predecessor generators held transient RSA keys and did not implement durable
holder custody. `interoperability/stage4e/vault.mjs` generates a holder RSA3072
key locally. The issuer sees only its public key and an authenticated possession
proof. The issuer-protected credential `cnf.jwk` binds that key. The standalone
holder can subsequently unlock its own key without issuer participation.

The vault encrypts PKCS8 key bytes with Node/OpenSSL AES-256-GCM, a fresh 32-byte
salt, 12-byte IV and fixed version AAD. RFC7914 scrypt N32768/r8/p1 derives the
key; parameters and input sizes are bounded rather than artifact-controlled.
This is a local encrypted storage envelope, not a new credential/protocol or
cryptographic primitive. A unique strong passphrase (minimum16 characters) is
required. Weak human passphrases remain susceptible to offline guessing. The
private directory is0700 and files0600; symlinks/nonfiles/oversize artifacts and
unsafe vault permissions fail closed. Creation is exclusive; file and directory
fsync precede a success receipt. Existing outputs are never silently replaced.

No ordinary credential export contains private keys, vault bytes, passphrase,
private evidence or confidential reviewer data. Secret byte buffers are cleared
where possible. JavaScript strings/OpenSSL key objects cannot guarantee complete
memory erasure; process/user compromise remains outside this storage guarantee.
Back up the encrypted vault separately from the credential. Loss of the key or
passphrase prevents new presentations. This is not hardware-backed custody,
universal recovery, browser-key extraction or validated cross-device migration.

Legacy unbound credentials retain their original verification properties; export
does not add holder binding. A valid signature alone does not establish current
issuer authority, status, possession, consent or policy acceptance.

## Credential access and Expo interfaces

Normal authenticated requestor navigation is Request → existing request →
**View issued credential** → **Your credential**. `CredentialScreen` uses the
existing `GET /v1/requests/{request_id}/credential`; backend ownership, active
requestor and role checks are unchanged. Existing Go integration tests establish
exact artifact retrieval, cross-holder404 and inactive requestor404. Responses
are private/no-store. UI state is remounted on principal, session or request
change; late responses cannot repopulate another session. Missing credentials
explain that simulated review does not issue a credential.

The view shows issued claim content, issuer/time fields and format while stating
that issuance is not current verification. **Export signed credential** downloads
`cvera-credential.sd-jwt` with `application/dc+sd-jwt` on web. iOS uses a private temporary `.sd-jwt` file and the existing React Native share
sheet, then deletes the temporary file after completion, cancellation or failure.
Android retains text sharing; receiving applications may not support the format. Cancellation, failure and “handed to platform”
are distinct. No clipboard automation, AsyncStorage credential persistence or
private-key sharing is used. A screen summary/PDF is not credential export.

The separately enabled **local synthetic workspace** is the actual Expo UI,
selected by `EXPO_PUBLIC_STAGE4E_LOCAL=1` on web only. Production/default auth
navigation is preserved. It connects only to an explicitly entered127.0.0.1
adapter; no production API is called. The holder capability opens only its own
issued artifact, offers exact-byte export, requests and full-disclosure preview,
authorization/cancellation, and a context-specific presentation. The verifier
capability cannot retrieve the credential; it evaluates an intentionally delivered
presentation without a Cvera reviewer account. Roles use distinct random local
capabilities supplied through a0600 file, held only in memory, not URL parameters.
These are local access controls, not claims of production verifier onboarding.

Inputs reset sensitive state on endpoint/capability/role changes. Operations show
loading and actionable errors. A local adapter is holder-owned software; never
point another person's UI at your holder capability. It remains unlocked until
stopped; browser/user compromise could misuse that session. Shut it down after use.

## Authenticated request and file exchange

The supported transport is an explicitly local/file-mediated bounded Stage4C
profile: signed request JWT, existing pinned verifier registry, fully disclosed
credential query and KB-JWT presentation. Request fields use OpenID4VP final
semantics, but file exchange does **not** implement a complete OpenID4VP server,
production `direct_post`, registration ecosystem or browser Digital Credentials
API. The signed HTTPS response URI is pinned/authenticated; delivery here is
explicitly local/manual to the intended recipient. No arbitrary network fetches
or redirects occur. Do not describe it as full OpenID4VP conformance.

`request.mjs` creates verifier-owned encrypted keys and fresh signed requests.
A newly exported public verifier record defaults to `allow:false`. The holder's
operator must independently establish its identity/key and explicitly approve the
allowed full-disclosure scope before pinning it; a self-signed request or supplied
key cannot authorize itself. A/B test registries are explicitly synthetic inputs.

`preview` authenticates the signed request and evaluates Stage4D policy before
returning protected claim content. It explains that the **entire** credential,
subject and identifiers are disclosed, including technically bound metadata.
There is no selective-disclosure claim. The preview ID binds exact request bytes,
credential bytes, client, DCQL and expiry. Release recomputes it; changed request,
credential, scope, identity or expiry invalidates consent. The caller must confirm
the displayed ID. Decline/cancel returns no presentation and does not alter the
credential. Stage4C rechecks trust before release and before nonce consumption.

File CLI commands require trusted policy/configuration separately from imported
credentials or verifier requests. Never copy an untrusted artifact's anchor,
policy, time or state path into verifier configuration. The fixed-clock tests are
deterministic; interactive requests and adapter use the real local clock. Trust
freshness remains900 seconds inclusive by default and verifier-controlled.

The synthetic loopback adapter binds127.0.0.1 only, pins Host and UI Origin,
requires per-role Bearer capabilities, rejects query strings, uses no cookies,
sets no-store/nosniff, limits JSON bodies and emits generic errors. It never logs
claims, keys, capabilities or private evidence. It is not a genuine public service.

## Replay, retained state and failure handling

Stage4C performs atomic challenge consumption within the adapter process.
`session.mjs` adds standalone verifier retention: an exclusive local lock,
reconstruction of authenticated high-water state from bounded prior inputs,
atomic replacement and file/directory fsync before successful return. The same
challenge is rejected across separate CLI invocations. Known old GOOD material
cannot replace a retained newer revoked list. The directory must be private.
This is a single-host local verifier ledger, not multi-host durable replay storage.
State backups themselves need trusted rollback protection in a production design.

Do not blindly retry an unclear operation. Exclusive outputs and fail-closed
errors can leave an output, `.next` or `.lock` after failure. Reconcile actual
persisted files, ownership, verified packet versions and challenge consumption
before an operator removes a stale lock. A lost acknowledgment does not prove no
write occurred. The CLI emits no success receipt on such errors. Adapter restart
loses its in-memory replay/version state: use standalone retained verification or
new independent version floors and new challenges. No indefinite offline currency
or absolute first-contact rollback guarantee is claimed.

## Human outcome semantics and journeys

`report.mjs` is a display adapter over the existing machine contract. It preserves
the complete machine result and original codes. It renders a synthetic success
only when the aggregate **and every mandatory component** match success. A
contradictory/malformed positive aggregate cannot display a positive headline.
Holder consent remains holder-local; verifier-side NOT_OBSERVABLE is not claimed
as independent proof of consent. The issuer's claim truth is also separate.

| Existing code/context | Human meaning and next action |
| --- | --- |
| ACCEPTED_SYNTHETIC_PRESENTATION | Synthetic presentation verified under the supplied policy; not genuine employer authority |
| VALID | The named integrity, binding or time check passed; not a global verdict |
| AUTHENTICATED / AUTHORIZED | The named identity or authorization check passed; these are separate |
| GOOD | Fresh authenticated status confirms good standing |
| UNKNOWN / INDETERMINATE | Required information is insufficient; obtain applicable trusted information |
| UNAVAILABLE | Required information temporarily unavailable; obtain fresh authenticated inputs |
| STALE | Updated verification information is required |
| INVALID | A named check did not pass; inspect artifact and trusted inputs, without alleging fraud |
| REVOKED | Authenticated revocation; do not rely on the credential |
| ROLLED_BACK | Older/conflicting trust material rejected; obtain current authenticated material |
| REPLAYED | Challenge already used; request a new interaction rather than resubmit |
| DENIED / UNAUTHORIZED | Protected use not permitted or required checks failed |

Headings and explanations distinguish attestation, issuance, presentation and
verification. Detailed codes supplement text; color alone never carries outcome.
Buttons have accessibility roles/labels, disclosure controls are explicit, and
inputs have labels. Actual desktop and390px web browser flows validate preview,
cancel, authorization, recipient delivery, independent result and replay denial.
See the [browser record](../validation/stage4e/browser-results.json) and screenshots.

Physical iPhone18ProMax/iOS27.2.1 acceptance is independently recorded under
Xcode27.2: final four native tests PASS, including original navigation/session/
error checks, real share cancellation, two-position accessibility and an added
Refresh GET check. The owner confirmed readable/usable Export, View credential
and Back controls and direct AirDrop receipt on the Mac. Received signed bytes
match the original fingerprint, and independent Go/JS agree on signature VALID.
The unchanged fixture expired during device preparation, so receipt-time temporal
validity is INVALID and current authority/status UNKNOWN; overall REJECTED is
correct. Export integrity does not override current-trust policy.

Native key custody/bound presentation is not advertised: the protected independent
Node20 holder client remains the presentation mechanism. Physical evidence is for
the authorized iPhone target; Android sharing has handler tests, not physical-device
acceptance. No simulator/browser result substitutes for this iPhone evidence.
See the [device runbook](../validation/stage4e/physical-device-runbook.md),
[actual device evidence](../validation/stage4e/physical-device-progress.json) and
[received artifact reconciliation](../validation/stage4e/native-received-artifact.json).

The owner reported that Refresh seemed inactive. Targeted and final native tests
prove one additional successful credential GET per tap. The data is unchanged and
there is no explicit completion acknowledgement; this is a minor UX finding, not
a reproduced retrieval failure. A guided successful test does not prove universally
intuitive UX. Improving completion feedback remains a later UX task.

## Security and privacy assessment

Threats: cross-holder access, unknown/unauthorized verifier, copied credentials,
wrong key, request/presentation substitution, stale/invalid/rolled-back trust,
replay, changed consent, local artifact tampering, permission failures, and
misleading aggregate display. The new tests plus unchanged B/C/D suites cover
these boundaries. Human-facing data is text, never executable HTML; no claims in
URLs, analytics, automatic clipboard writes or raw error logs. Export is an
intentional disclosure; avoid untrusted downloads/recipients and protect devices.

A legitimate recipient can copy disclosed information. Fully disclosed credentials
and stable subject/key/status references are linkable across presentations; fresh
nonces do not provide unlinkability. Bulk Stage4D status transfer avoids per-index
requests but does not remove all correlation or availability dependencies.
Synthetic roots and explicit allowSynthetic policy remain isolated; no synthetic
publication occurs in genuine namespaces. Browser XSS, compromised local software,
weak passphrases, malicious trusted roots, endpoint malware and coercion are not
solved by this bounded increment. Do not expose the loopback adapter to a LAN.

## Normative traceability (inspected 2026-11-28)

| Reference/version/status | Applicable requirement | Implemented evidence |
| --- | --- | --- |
| [RFC9901](https://www.rfc-editor.org/rfc/rfc9901.html), Standards Track Nov2025 §§4.1.2,4.3,7.3 | Issuer-protected cnf, KB-JWT, sd_hash, aud, nonce, time | Existing C engines; separate holder proof and A/B presentations; inherited adversarial vectors |
| [SD-JWT VC draft18](https://www.ietf.org/archive/id/draft-ietf-oauth-sd-jwt-vc-18.html), Internet-Draft Aug2026 | dc+sd-jwt, vct, confirmation and profile compatibility | Exact credential export and unchanged B/D consumers; fully disclosed subset |
| [OpenID4VP1.0 Final](https://openid.net/specs/openid-4-verifiable-presentations-1_0-final.html), July2025 §§5,6,8,14 | Authenticated requests, DCQL, nonce/response binding and replay | Stage4C request factory/authentication; explicit file-transport limitations above |
| [OAuth status-list21](https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-21.html), Internet-Draft June2026 | Authenticated status-list issuer/index/URI and freshness | Unchanged D engine; GOOD/REVOKED original-byte equality and inherited boundary tests |
| [RFC7515](https://www.rfc-editor.org/rfc/rfc7515.html) / [RFC7517](https://www.rfc-editor.org/rfc/rfc7517.html), May2015 | JWS validation, explicit trusted public keys | Independent Go jwt and JS JOSE; no request-controlled trust anchors |
| [RFC8725](https://www.rfc-editor.org/rfc/rfc8725.html), BCP Feb2020 §§3.1,3.11,3.12 | Algorithm restriction, explicit typing, mutually exclusive validation | Existing B/C/D RS256/type guards and negative suites preserved |
| [RFC7914](https://www.rfc-editor.org/rfc/rfc7914.html), Informational Aug2016; [Node20 crypto](https://nodejs.org/docs/latest-v20.x/api/crypto.html) | Established KDF/AEAD implementation guidance | scrypt and AES-GCM local encrypted storage; no bespoke cryptographic primitive |
| [W3C VC2.0](https://www.w3.org/TR/2025/REC-vc-data-model-2.0-20250515/), Recommendation May2025 | Issuer/holder/verifier role and privacy guidance | Distinct actors, consent, full-disclosure/linkability limitations; not a JSON-LD VC format claim |
| [React Native0.81 Share](https://reactnative.dev/docs/0.81/share) | Platform share success/dismissal behavior | Native handler tests plus actual iPhone cancellation/direct AirDrop and received-byte verification |

## Infrastructure readiness and Stage 4F prerequisites

No new production schema, managed database or private verification service is
required for local holder retention and file-mediated reuse. The holder vault is
not a server-side account password store. Local state is single-user and bounded.
Genuine production readiness still requires explicit decisions and verification:

| Concern | Repository evidence / required production preparation |
| --- | --- |
| PostgreSQL compatibility | Existing migrations through000022 and Go/pgx tests use PostgreSQL16; rehearse the full schema on the selected managed PG version and extensions before cutover |
| Roles, ownership and ACLs | Security-definer functions pin search paths and depend on approved owners/runtime ACLs; managed service may restrict postgres/superuser/BYPASSRLS, so compare catalogs and RLS/trigger owners rather than assume role-name equivalence |
| Migration baseline | Verify registered migrations, function signatures, table ownership, triggers, grants and immutable protected records against a restored clone; no automatic production migration in4E |
| Backup/restore | Encrypted full backup plus globals/role recreation plan, checksum and independent isolated restore; define RPO/RTO, PITR and restore rehearsal on managed service; keep originals and audited recovery artifacts |
| Cutover/rollback | Separate authorization, write-freeze/connection drain, exact app/schema hashes, credential delivery, read-only verification, rollback decision and no ambiguous dual-writer operation; prefer additive schema on application rollback |
| Replay/authorization state | Genuine multi-instance verifier needs durable atomic challenge consumption and context-bound consent/session controls; local process/lock is not distributed coordination |
| Verifier versions | Persist authenticated high-water state or trusted floors across restart/recovery; restoring an old backup must not silently reintroduce trusted rollback |
| Public status | Authorized projections, allocation uniqueness/no-reuse, revocation/reinstatement policy, refresh SLO, signed publication provenance and authenticated cache invalidation |
| Signer custody | Approved genuine signer, protected keys, rotation/recovery/retired-key policy and restricted operations; local synthetic keys are not this infrastructure |
| Monitoring/access | Least-privilege TLS connections, credential rotation, audit trails without private payloads, availability/freshness alerts, protected historic records and operator separation |
| Lifecycle | Fresh genuine delegation, issuer eligibility, approved disclosure scope and issuance authorization; explicit renewal, supersession, revocation and historical/current authority semantics |

Proceed to a separately approved managed-database readiness/rehearsal phase after
4E acceptance, not procurement/migration under this branch. Stage4F genuine use
also requires holder-key lifecycle/recovery decisions, actual device acceptance,
fresh public trust availability and a genuine independently observed lifecycle
pilot. Successful synthetic short-term reuse is not lifetime-validity evidence.
