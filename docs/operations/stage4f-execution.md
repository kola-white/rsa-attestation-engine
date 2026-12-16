# Stage 4F execution ledger

Status: **in progress; genuine acceptance is not established**. The governing
authorization is the owner's consolidated Stage 4F authorization, December 6,
2026. This ledger is a resumable checkpoint, not an acceptance declaration.

## Current checkpoint — December 6, 2026

Subsequent local governed-publication work is described in
[the implementation architecture](../architecture/stage4f-governed-publication.md)
and [its regression record](../validation/stage4f/publication-outbox-regression.json).
It adds an immutable signed outbox, a one-connection publisher lease, conditional
Spaces distribution, raw JWT aliases and atomic bulk pointers. A private provider
probe passed and was cleaned up. Full local Go regression: 634 tests/subtests,
zero skipped; targeted database tests: 27; isolated Node 20: 20 vectors plus four
retained scenarios, 54 matching evaluations and four CLI checks. These are
engineering/synthetic results, not genuine lifecycle evidence. Migrations
000025–000026 and publication activation remain pending at this checkpoint.
No production authority/status projection or genuine credential was created.

The portable holder/access increment is integrated in
[PR #159](https://github.com/kola-white/rsa-attestation-engine/pull/159).
Reviewed feature: `98718b1f28e33dc5c3eb1382d46c01303467f624`.
Squash/main and verified production: `940a01904c9be9917f2b0d33ba83e40b4025fff3`.
Both trees are `c0eb6c369326d8365a77db5dd42ae4749fcdc9af`.
[Durable intermediate release record](https://github.com/kola-white/rsa-attestation-engine/pull/159#issuecomment-7464687017).

- [Pre-merge CI](https://github.com/kola-white/rsa-attestation-engine/actions/runs/47697187669): success.
- [Post-merge CI/API](https://github.com/kola-white/rsa-attestation-engine/actions/runs/47697844075): success, 20:28:26–20:41:26 UTC (13 minutes).
- [Spaces publication](https://github.com/kola-white/rsa-attestation-engine/actions/runs/47697844108): success, 20:28:26–20:28:52 UTC (26 seconds).
- Vercel Production deployment `8332147815`: success, same SHA. API runtime,
  frontend origin/CDN provenance, auth readiness, protected-access denial,
  effective pool caps, verified managed TLS and protected-record fingerprints
  passed. No separate GitGuardian result was reported or classified PASS.
- Migrations 000023–000024 committed atomically before application rollout.
  Intended ownership/ACLs passed; zero grants, holder bindings, status cohorts
  and allocations were activated. No genuine credential or projection issued.
- The current off-host encrypted managed checkpoint was authenticated and
  includes all 34 Cvera and 26 Kratos tables after the five additive tables.
  No restoration or new RPO/RTO demonstration is claimed. The corrected
  preflight used the actual IR-06 managed checkpoint (about 90 seconds old),
  explicitly excluding the historical IR-04 source manifest initially inspected.
  Accepted Mac, key-custody and total-host-loss limitations remain unchanged.
- Local main and origin/main were synchronized to the squash SHA. Protected
  recovery and live-smoke heads are unchanged; Git integrity passed. Final
  programme branch cleanup/CL01–CL18 closure remains pending.
  The PR #159 feature branch itself was safely deleted locally/remotely after
  merge-metadata and exact-tree verification; its tracking reference was pruned.

Current local branch: `feat/stage4f-governed-lifecycle-publication`, based on
`940a019`. Its next changes are **local only**, not deployed:

- Typed trust/status signing and a public projection reuse the existing
  authority journal, key bindings, one-bit status profile and private-key
  custody. Only one explicitly selected authorization is projected. Private
  adjudication identities, evidence references and journal identifiers are
  excluded. Existing status parsing is shared with publication inspection.
- Synthetic independent validation passed 20 vectors/four retained scenarios,
  54 matching Go/JavaScript evaluations and four CLI checks; five new vectors
  originate in the actual Go projector/signer. Stage 4D regression passed
  98 scenarios, 220 evaluations and 16 distribution checks. These are not
  genuine delegation or production-publication evidence.
- Migration 000025 requires a fresh request-scoped mandate at both portable
  preparation and commit, independently of preserved legacy organization
  assignments. It is **not applied**. The affected database suite passed 24
  tests/subtests, zero skips, including legacy-only denial and exact SQLSTATE
  42501 denial of private helper calls. Production's empty status cohort keeps
  genuine issuance unavailable while the stricter genuine path is completed.
- Durable publication/outbox/distribution integration, renewal/supersession,
  the remaining genuine user interactions and actual lifecycle evidence remain
  outstanding. No genuine scope may be activated merely because these
  synthetic policy-path tests pass.

Projection policy preserves the existing one-bit status representation and
16,384-byte minimum cohort. Padding alone proves neither credential existence
nor trust; a genuine signature, bound reference, authority, fresh evidence and
holder/presentation checks remain mandatory. Publication tokens expire after at
most 1,800 seconds, bounded by the root registration, while default freshness
and status TTL remain 900 seconds. Authority intervals are rounded inward to
the existing integer-second representation; ambiguous boundary seconds fail
closed. Historical active intervals remain separate from later inactive ones.
The explicit issuance-time reliance mode is not silently replaced by current
authority policy. No reinstatement operation is added.

Latest owner-reported headroom is **83% five-hour / 53% weekly**, not a live
measurement. No sensitive operation remains active. Owner/reviewer/consent
dependencies below remain outstanding; do not infer completed forms or a
reviewer's decision from proposed participants or draft text.

## Signer continuity and integrated issuance history

The signer-continuity increment is integrated in [PR #158](https://github.com/kola-white/rsa-attestation-engine/pull/158).
Reviewed head: `80a00b70e6ad4f729452bdf1afd9ca18b9590772`.
Squash/main and production: `08451eea94b4cea06681ed424e74e31a64a0f04d`.
Both trees are `5dcaf688c728e668a05f6d8f4962ca8e98683fdd`.

`issuer-prod-2026-12` is now the active, read-only mounted production signer.
The old key is retired from active application selection, **not revoked or
deleted**; its registration expiry and historical public material are preserved.
The new registration expires January 5, 2027, 15:10:59 UTC and preserves the
24-hour claim-lifetime cap. This is technical Cvera key eligibility, not employer
authority or approval of a personal claim.

The interrupted activation request was reconciled read-only: it had not executed.
The subsequent controlled activation passed health, exact-release, mount and
effective-pool checks. Post-activation managed TLS, pool controls, retained-source
fence and protected-record fingerprints passed. Public API/auth/denial, Vercel
Production and origin/CDN release checks passed. No genuine credential issuance
or genuine authority/status projection was performed.

- Pre-merge [CI](https://github.com/kola-white/rsa-attestation-engine/actions/runs/47666865590): success.
- Post-merge [CI/API deployment](https://github.com/kola-white/rsa-attestation-engine/actions/runs/47667524100): success, attempt 2.
  Attempt 1 was cancelled after its holder-interoperability step stalled for over
  24 minutes; that same step took six seconds pre-merge and the fresh local
  reproduction passed. Logs were retained. One same-commit retry completed every
  required check and deployment. The stall's underlying cause is unestablished;
  it was not waived or classified as a successful test.
- [Spaces publication](https://github.com/kola-white/rsa-attestation-engine/actions/runs/47667524138): success.
- No separate GitGuardian result was reported; none is represented as PASS and
  no exception or security-control reconfiguration was introduced.

The following portable issuance work is now integrated through PR #159:

The validated portable issuance checkpoint was committed as `cd4afc7`; baseline
reconciliation commit `d1aea27` preserves that exact tree while incorporating
the squash-merged signer baseline. Local main now includes `08451ee`.

- Migration 000023: subject-owned durable proof challenges, immutable confirmed
  holder keys, non-cycling status allocation and revocation projection. No cohort,
  authority or credential is seeded by the migration. Applied without activation.
- The production issuance handler requires portable preparation; paired signed
  holder/status fields reuse the existing locked issuance engine. Historical
  unbound artifacts keep their existing verification path.
- Bare holder-bound credentials cannot obtain `VERIFIED` through the old
  credential-only API. Failed evidence checks are not falsely called revocation.
- Genuine presentation requires explicitly bounded trusted-anchor eligibility.
  Signed trust-token expiry cannot exceed that configured window.
- Independent Go verification persists replay and authenticated version state
  before output, through a private operator-selected `--state-dir`. The existing
  replay snapshot API is reused; MCP-01 synthetic guards remain unchanged.
- JavaScript genuine verification reuses the existing protected retained session.
- Migration 000024 adds expiring, immutable, request-and-claim-scoped issuer
  access. It preserves existing organization assignments without requiring a
  new reviewer to receive organization-wide access. Scope changes, expiry,
  revocation and inactive/non-reviewer principals deny access. Existing authority,
  independent review, signer and holder gates still apply. No principal or grant
  is seeded. Applied without activation.
- Its owner-only manual dispatch operation records the existing pending-review
  transition and audit event. Runtime cannot execute it. Dispatch neither
  approves evidence nor establishes authority or issues a credential.
- Holder preview and release now reuse protected retained trust state. A local
  authorization ticket is consumed before a presentation success receipt; it
  cannot authorize another release after restart. The genuine-policy file CLI
  requires explicit local policy and uses its operating-system clock. Received
  material cannot replace roots, policy, expected subject or evaluation time.

Latest local checks: 19 database/HTTP tests/subtests passed with zero skips;
isolated Node 20 policy tests passed 15 vector scenarios plus four retained-state
scenarios, with 44 matching evaluations. Separate Go processes and JavaScript
retained sessions deny replay and reject old GOOD material after known revocation.
The affected Stage 4E regression passed 37 tests/six independent evaluations.
These are synthetic engineering tests, **not genuine lifecycle acceptance**.

The subsequent scoped-access/manual-dispatch suite passed 23 tests/subtests,
zero skips. An initial dispatch test exposed a missing *fixture* column used by
the existing production AUTO dispatch path; the minimal fixture now explicitly
includes that column. The first full regression then exposed an older workflow
fixture that omitted portable preparation/holder binding and expected bare
`VERIFIED`. It returned 503 as required by the new portable handler (614 other
tests/subtests passed). The test now completes real proof binding and requires
bare-credential REVIEW with no disclosed claim/commitment. These failures were
not waived. The final full Go rerun passed **615 tests/subtests, zero skips**;
see [the result](../validation/stage4f/go-portable-regression.json).
Vet and API build passed. Focused race checks passed for the retained verifier,
holder presentation, portable trust, evidence credential and MCP verifier
packages. The first race invocation included a nonexistent `mcpadapter` path;
the four real packages passed and the actual `mcpverify` package passed separately.

The expanded holder regression passed 40 tests (previously 37; three retained
holder authorization tests added), with six matching independent evaluations.
Isolated Node 20 policy validation passed 15 vectors, four retained scenarios,
44 matching Go/JavaScript evaluations and four separate CLI checks. CLI checks
cover protected preview output, genuine-policy verification, replay denial and
refusal of received material containing policy overrides. All inputs are
ephemeral synthetic test material, including those exercising genuine-policy
classification. No fresh physical-device or actual genuine lifecycle acceptance
is claimed.

Unavoidable owner inputs remain in private drafts at
`~/Cvera-Recovery/stage4f/owner-input/`: real organizational records/delegation,
the separate reviewer's acceptance and actual decision, and exact holder consent.
Case-review access does not confer issuance permission. The separate non-claimant
issuer mandate is included in the private delegation draft; no grant is inferred.

The headroom at that earlier checkpoint was 34% five-hour / 64% weekly;
the current observation is recorded above. Genuine acceptance remains gated
on the authority/reviewer/consent dependencies.

## Initial baseline and preparation history

- Initial local main, origin/main and production checkout:
  `0e12d15144b9ccb9047f7d6d9ff6c4359841179b`.
- Feature branch: `feat/stage4f-genuine-credential-lifecycle`.
- Accepted IR-06 remains authoritative: managed `cvera-prod-db` is the sole
  production database; the original instance remains fenced and retained.
- December 6 read-only managed-database check: `issuer-prod-2026-10` is current
  and unrevoked, expires December 10 at 00:00 UTC, claim lifetime 86,400 seconds.
  Its registered SPKI matches the production key's derived public SPKI.
- A replacement RSA-3072 key, `issuer-prod-2026-12`, was prepared in the existing
  restricted host custody boundary. Only its public key entered this repository.
  Its additive managed-database registration was verified current December 6,
  15:10:59 UTC, through January 5, 2027, 15:10:59 UTC, preserving the existing
  30-day registration window and 24-hour maximum claim lifetime.
  **It is not yet activated or published.** The old key/registration is preserved.
- No Stage 4F credential has been issued, no genuine authority/status material
  published, and no Stage 4F production application change deployed.
- Starting owner-reported headroom: five-hour allowance 100%, weekly 76%; reset
  times and subsequent consumption are unavailable. These are not elapsed hours.

Private operational evidence is retained under `~/Cvera-Recovery/stage4f/`:
`initial-baseline.json`, `signer-preparation-intent.json` and
`signer-preparation-result.json`. Do not put private evidence or secrets in Git.
An existing preparation intent must be reconciled before retrying key creation.
`signer-registration-intent.json` and `signer-registration-result.json` retain
the attributable technical rotation basis and additive database receipt. This
registration establishes no employer delegation or authority over the claim.

## Implemented locally so far

- Additive public key; configurable read-only signer mount with the existing
  configuration retained as the default. No automatic key selection or renewal.
- Signer loading rejects weak RSA and ambiguous/trailing PEM material.
- Explicit genuine-policy adapters reuse the portable trust engine. Existing
  synthetic adapters and MCP-01 remain synthetic. A trusted evaluator may return
  `ACCEPTED_PRESENTATION`; synthetic acceptance retains its existing code.
- Existing holder preview/release/evaluation functions accept a trusted local
  evaluator, without allowing serialized holder input to install policy.
- The established proof validator is reusable with database-backed challenge
  consumption. The issuer can sign paired holder-key/status bindings supplied
  by trusted locked preparation. Durable production integration remains pending.
- Human reports distinguish genuine-policy and synthetic classifications and
  continue requiring every mandatory constituent check.
- The legacy TypeScript verifier is excluded from reliance decisions: it returns
  `LEGACY_VERIFIER_UNSUPPORTED` without fetching unsigned trust files or logging
  credential contents. Historical Stage 4B diagnostics remain historical evidence.

Synthetic tests of a non-synthetic policy path are **not genuine authority or
issuance evidence**. Local changes still require final review and integration.

## Observed targeted validation

- Go 1.26.11: signer/evidence-credential, portable-trust, holder-presentation and
  MCP adapter package tests passed. A sandbox cache-access failure was resolved
  by running the same tests with authorized cache access; it was not a test pass.
- Stage 4D isolated Node 20 regression: 98 scenarios, 220 matching evaluations,
  16 publication/distribution checks passed.
- Stage 4E isolated Node 20 regression: 37 tests, six matching independent
  evaluations passed. No new physical-device run was performed or claimed.
- New isolated Node 20 policy-path exercise: 13 scenarios, 32 matching Go/JS
  evaluations passed, including two presentations, replay, stale/revoked status,
  retained rollback detection, adapter separation and human outcome consistency.
  The first native run exposed an adapter-error classification mismatch; it was
  corrected and the final isolated exercise passed.
- First PR #158 CI failed on an existing malformed-status vector after typed
  issuance status fields were added: Go categorized the malformed reference as
  claim-binding failure while JavaScript retained the separate status failure.
  Core binding now decodes only its own fields; status and holder confirmation
  remain validated by their respective layers. The complete Stage 4D isolated
  suite and the expanded policy exercise passed after remediation. The failure
  was not waived, and remote revalidation remains mandatory.
- Fresh read-only production checkpoint confirmed managed TLS, unchanged pool
  controls, the retained source fence and unchanged protected-record digests.
  The short startup-log window no longer contained pool metadata; the validator
  reused the accepted IR-06 effective-limit observation only after confirming
  the identical image and uninterrupted container start. No production setting
  was changed to obtain this evidence.
- Full Go regression checkpoint: 586 tests/subtests passed, zero skips, using a
  disposable bounded local PostgreSQL 16 database; it was removed afterward.
  Subsequent holder/status additions passed their affected package tests.
- The Node client suite, including legacy verifier exclusion, passed 49 tests.
- Race tests passed for signer, evidence credential, holder presentation,
  portable trust and MCP adapter packages. Vet passed. The initial API build
  command used a nonexistent `cmd/api` path; `cmd/server` is the actual entry
  point and its corrected build passed. Remote integration/security checks remain pending.

## Specification continuity

No credential or status profile is upgraded. The optional signed `cnf.jwk` and
presentation proof continue the bounded requirements in
[RFC 9901 §§4.1.2 and 4.3](https://www.rfc-editor.org/rfc/rfc9901.html),
the pinned [SD-JWT VC draft-18](https://www.ietf.org/archive/id/draft-ietf-oauth-sd-jwt-vc-18.html)
and [OAuth Token Status List draft-21](https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-21.html).
The latter two are work in progress, not published RFCs. Reuse the
[Stage 4D traceability](../architecture/stage4d-portable-trust-status.md) and
Stage 4C verifier-request profile. RSA-3072, paired holder/status issuance,
explicit genuine-policy selection, the 900-second default freshness limit and
the signing registration/claim lifetimes are Cvera policy decisions. This
increment claims neither complete OpenID4VCI transport nor selective disclosure.

Reproduce the new policy exercise from the repository root, with existing Go,
Docker, `node:20` image and installed locked Node dependencies:

```sh
python3 interoperability/stage4f/run-policy-tests.py --output /private/tmp/cvera-stage4f-policy.json
node --import ./node_modules/tsx/dist/loader.mjs --test tests/legacy-verifier-exclusion.test.ts
```

The generator exits before verifier execution. The verifier runs without network,
as an unprivileged user with a read-only root and only public inputs/runtime
mounted. No real authority, private keys, application tokens or database access
are supplied to that verifier. See `docs/validation/stage4f/` for result records.

## Consolidated genuine owner dependencies

Candidate: the owner's proposed NorStar Systems LLC organizational role; personal
claim details and account mapping remain private. The proposed title is subject
to documentary confirmation. Do not infer employee,
payroll or tax classification. The accepted prior pilot guidance supports an
owner-qualified management role; neither entity formation nor a manager listing
alone establishes ownership, founding status, authority to delegate or start date.

1. Retain current official entity records, governance/representative-power
   evidence, and evidence of the exact role/date in protected private storage.
2. Sign a fresh, attributable NorStar delegation identifying Cvera, the scope,
   effective bounds, withdrawal mechanism and overlapping capacities. Reconcile
   the existing authority journal; do not replay historical activation scripts.
3. The proposed separate reviewer must explicitly accept a fresh, one-case genuine review delegation and
   use her own account. Resolve her canonical identity privately. Case-review
   access, HR issuance access and organizational authority are distinct grants.
4. Submit a fresh bound claim and actual evidence through the supported protected
   request/evidence workflow. Resume upload remains optional. Do not reuse a
   simulated request or approve a placeholder document.
5. That reviewer personally reviews the actual immutable evidence and bound claim, then
   records approval or rejection and her rationale through her own session.
6. Obtain separate attributable holder consent for retention/export, two named
   verifier contexts, and a dedicated revocation/supersession demonstration.
   Each presentation still requires its actual context-specific authorization.

Use the existing [private delegation templates](norstar-delegation-and-decision-templates.md)
as a starting point; their historical separate engineering authorization gates
are superseded by this Stage 4F authorization, **not** their legitimacy checks.
No completed form, signature, personal document or account credential belongs in
chat, Git, CI artifacts or public trust publication.

## Independent genuine-policy file exchange

`interoperability/stage4f/holder-cli.mjs` reuses the Stage 4E vault, disclosure,
presentation, report and retained-session implementations. It is local tooling,
not a remotely accessible service, and does not confer organizational authority.
Use a separate private state location for each holder and each verifier. Keep
configuration files mode 0600 and state/output directories mode 0700.

An operator-installed JSON configuration contains exactly `anchor`, `policy`,
`credential`, `material`, `request`, `verifiers` and `state`. The first two are
explicit trusted inputs with synthetic acceptance disabled and bounded anchor
eligibility. The other fields are local paths. `material` contains only
`trustMaterial` and `statusMaterial`; it cannot install policy or roots. Real
trust inputs must be established through the governed activation workstream,
which remains incomplete. Do not turn a test anchor into genuine authority.

```sh
node interoperability/stage4f/holder-cli.mjs preview /private/path/holder-config.json /private/path/preview.json
node interoperability/stage4f/holder-cli.mjs present /private/path/holder-config.json /private/path/preview.json CONFIRMED_PREVIEW_ID /private/path/holder.vault /private/path/presentation.sd-jwt
node interoperability/stage4f/holder-cli.mjs verify /private/path/verifier-config.json /private/path/presentation.sd-jwt
```

The holder must inspect the actual claims, verifier and disclosure scope in the
protected preview file and explicitly confirm its ID. An agent copying that ID
is not holder consent. Decline by not invoking `present`. Supply the vault
passphrase only through the established protected stdin/credential mechanism,
never an argument, shell history or chat. The verifier needs no vault,
passphrase, application account, database access or signing key. Existing
Stage 4E exact-byte retention/export and encrypted-vault setup remain reusable.

State is single-machine, exclusively locked, flushed and atomically replaced
before returning success. It retains up to 1,000 input packets and is not a
distributed store or protection against malicious restoration of an entire old
state backup. Ambiguous errors retain the lock; preserve state and output files
for reconciliation, rather than deleting locks or automatically retrying.
Protected preview/output files can contain the fully disclosed credential's
personal and technical identifiers; do not commit or log them. A verifier can
retain information after authorized disclosure. Cross-device key recovery and
new mobile transport are not added by this increment.

## Pending engineering and exact next actions

1. The governed signer rotation, portable holder-binding/status allocation and
   durable publication engineering are integrated through PRs 158–160. Retain
   their accepted evidence. No genuine trust scope or issued credential has been
   activated by those increments; genuine activation remains gated on legitimacy.
2. Complete the holder interaction and governed renewal/supersession path without
   replacing original receipts, artifacts or the original evidence adjudication.
3. Establish actual fresh authority, reviewer acceptance and subsequent genuine
   adjudication through the protected workflow. Written reviewer acceptance is
   distinct from approval of any evidence or permission to assume that approval.
4. Complete genuine holder retention and two independent Go/JavaScript verifier
   interactions after authority, reviewer decision and consent are established.
5. Finish lifecycle negatives, production acceptance, PR/security/deployment and
   CL01–CL18 closure. No final criterion is satisfied merely by this ledger.

Retain the existing RPO/RTO and total-host-loss limitations; infrastructure is not
reopened. Preserve recovery and live-smoke branches. No Phase 2 work is authorized.

## Reviewer issuance and local holder authorization checkpoint

The evidence-review screen now uses the existing evidence-eligibility and
issue-evidence endpoints. The reviewer must explicitly confirm issuance under
the current case-specific mandate. Readiness alone neither signs a credential
nor establishes verification. The backend still rechecks authority, adjudication,
holder binding, signer eligibility and policy atomically. The UI discards the raw
credential from the operation response and shows a receipt; only the holder's
existing authorized retrieval/export path delivers it. Ambiguous issuance
responses disable retries pending operator reconciliation. Session changes reset
the view. Synthetic, claimant-self and ineligible contexts cannot initiate the
operation. New claims start with empty fields, and ATTESTED displays as
“Attestation recorded”, rather than implying current verification.

For a Mac holder, the optional native consent helper displays the complete
protected preview as plain text, including the actual verifier and disclosure.
Decline is the default. Authorization requires a personal acknowledgement and
button click. The helper checks expiry and unchanged preview bytes again after
the dialog. It emits no claims and creates a new restricted receipt only after
authorization. The receipt binds the exact bytes, ticket and authorization time;
it expires after 120 seconds or earlier request expiry. It is a trusted local
human-interaction record, not a digital signature, attestation, verifier grant or
independent proof of holder possession. An agent must not click on the holder's
behalf. Local file protection is not hardware-backed identity attestation.

```sh
swiftc interoperability/stage4f/holder-consent.swift -o /private/path/holder-consent
# After the existing holder-cli preview command; the holder operates this dialog:
/private/path/holder-consent authorize /private/path/preview.json /private/path/consent.json
node interoperability/stage4f/holder-cli.mjs present-authorized /private/path/holder-config.json /private/path/preview.json /private/path/consent.json /private/path/holder.vault /private/path/presentation.sd-jwt
```

Use the existing protected stdin mechanism for the vault passphrase. Paths above
are examples. Preview files must be mode 0600 in holder-owned 0700 directories;
existing receipts are never overwritten. The presentation engine rechecks the
authenticated request and actual disclosure and consumes retained authorization
state before success. This increment does not add a network endpoint or access
to any issuer key, Cvera account or database in the independent holder/verifier.

Observed local checks: 53 client tests, 4 requestor outcome UI tests, 10 credential
and device-handler tests, 10 headless Chrome component interactions, 3 consent
receipt tests, 7 non-interactive native parser cases, and Expo TypeScript with
zero diagnostics. The focused issuance transport tests separately passed all
4 cases under isolated Node 20. The affected policy harness passes 20 vectors,
4 retained scenarios, 54 matching Go/JavaScript evaluations and 5 CLI checks.
The added fifth CLI check proves denial before holder-key access when a native
receipt records decline. Synthetic material remains explicitly classified;
neither these counts nor native compilation demonstrate genuine human consent,
reviewer acceptance/adjudication or new physical-device acceptance. The actual
native dialog still requires the holder's genuine context-specific exercise.

Reproduce the bounded checks:

```sh
npm run test:evidence-client
npm run test:requestor-review-ui
npm run test:credential-ui
npm run test:holder-consent
npm run typecheck:expo
python3 interoperability/stage4f/test-native-consent.py /private/path/holder-consent
python3 interoperability/stage4f/run-policy-tests.py --output /private/path/policy-results.json
# Use existing installed local browser tooling; no package installation required:
CVERA_PUPPETEER_MODULE=/absolute/path/to/puppeteer.js CVERA_CHROME_PATH=/absolute/path/to/Chrome node tests/credential-issuance-ui.browser.cjs
```

The component harness runs actual React state and API-client branches with only
native host primitives substituted and synthetic transport fixtures; application
network requests are blocked. It covers confirmation/cancellation, concurrent
clicks, unavailable signer, missing authority, malformed readiness, ambiguous
commit response and authorization denial. It does not render the complete Expo
application or substitute for genuine reviewer interaction. A first attempted
Linux run using host-installed Darwin esbuild failed before test execution; the
four isolated transport tests were subsequently transpiled to plain JavaScript
and passed in Node 20 without host native dependencies. Native compilation first
hit the local sandbox compiler-cache restriction and succeeded with that cache
access approved. Neither preparation failure is counted as a passing test.

## Authentication diagnostic privacy remediation

Before genuine account operations, a targeted review found credential-bearing
diagnostics in the existing authentication provider and login/registration
screens. Console sinks were removed from those three surfaces. The non-logging
TypeScript AST remains unchanged: authentication storage, CSRF, cookie handling,
token exchange/renewal, authorization and user interactions are preserved.
Six synthetic functional/privacy tests pass, including an isolated Node 20 run;
the client suite passes 59 tests and Expo TypeScript reports zero diagnostics.
See `docs/validation/stage4f/auth-diagnostic-privacy.json`. Reload existing clients
after deployment before the next genuine sign-in; no live tokens were collected
or printed, and no third-party compromise or global session rotation is inferred.

### Mac-controlled holder operations

`interoperability/stage4f/mac-holder.swift` is a local operational broker for the
existing Stage 4E encrypted vault and Stage 4F holder CLI. It is not a new
presentation protocol or a hosted service. Install its compiled executable and a
restricted, hash-pinned runtime manifest beneath the holder's private recovery
folder. Keep the holder data separate from browser authentication, issuer keys,
original evidence and verifier inputs.

The broker stores a random vault passphrase in a dedicated macOS Keychain item
with executable-specific access. It delivers the passphrase over stdin to the
existing CLI in a pinned Node 20 container with networking disabled, a read-only
root, an unprivileged user, bounded memory/CPU and a 45-second command timeout.
Only the curated runtime and holder data are mounted. There is no secret export
command. The non-secret `selftest` exercises Keychain storage/retrieval and
isolated stdin delivery before genuine key creation. `init` refuses existing
outputs or a duplicate Keychain item; failures require reconciliation, not
automatic regeneration.

Before `proof`, the holder must personally confirm the actual claim and public
key fingerprint. The protected manifest records that confirmation and the exact
public JWK digest. A proof also requires the expected issuer, a well-formed fresh
challenge and a current timestamp. Binding uses the actual requestor's
application session through the existing challenge/binding endpoints. Operator
access does not substitute for a requestor session. Each later presentation
still requires the existing authenticated disclosure preview and matching
context-specific consent receipt.

This is software-key custody: retain both the encrypted vault and access to its
Keychain passphrase. Hardware non-exportability, universal cross-device recovery
and total-host-loss recovery are not established. The broker uses the existing
macOS Keychain ACL APIs, which carry deprecation warnings; support is bounded to
the tested Mac configuration. Do not copy the vault, Keychain data, credentials,
genuine artifacts, consent receipts or local configuration into Git. Never
mount the holder vault or Keychain access in an independent verifier environment.

### Selected genuine issuer authority

Migration `000027_portable_authority_selection.sql` binds portable preparation,
readiness and persistence to the authorization explicitly selected by the
existing publication configuration. No configuration or authority is activated
by the migration. Missing configuration is unavailable; a missing or inactive
selected authorization cannot fall back to a historical grant for the same
organization. Selection comes from trusted database configuration, never a
request field.

The complete locked authority snapshot is validated before narrowing its
entries. The existing resolver and evaluator then determine authority; this
adds no policy engine. The original recording boundary is retained. Signing and
its post-signing check use the same selected source, while the SQL commit guard
independently requires the selected authorization's grant identity. Readiness
uses the same selection. Renamed implementations and the configuration helper
remain owner-only, including under hostile default function privileges.

Deploy the application selection code and migration together before genuine
scope activation or issuance. Pre-migration compatibility fixtures retain their
historical behavior; they are not evidence that genuine issuance may bypass the
new selected-authority requirement. Public projection, source authorization,
reviewer adjudication and holder consent remain separate gates.

## Transactional lifecycle persistence checkpoint

Migration `000028_portable_lifecycle.sql`, after `000027`, adds an immutable
credential ID/digest registry and separate lifecycle receipts. It backfills only
registry metadata and registers future original receipts through a trigger.
The original one-credential-per-request constraint, original signed artifact,
request status and human review records remain intact. The status allocation FK
references the shared registry; source-specific immutable guards still require
the exact request, credential and signed status reference.

The internal `IssuanceEngine.ApplyLifecycle` backend has no HTTP route or runtime
role grant. A trusted operator must first reconcile the actual executed technical
mandate and holder consent and install a bounded, one-operation lifecycle grant.
The grant binds the operation UUID, immediate parent, action, technical actor,
selected authorization and exact claim/manifest digests. A nonempty reference is
not itself evidence of attributable consent. No genuine grant is installed by
the migration or synthetic fixtures, and no automatic renewal is introduced.

Preparation locks the selected publication configuration, status cohort and the
existing root case/evidence context. It resolves the original immutable review
timestamps, checks the dedicated technical grant, and allocates a new,
non-recycled status index. The backend reuses `RenewLocked`, the registered
current signer and the existing complete authority resolver. It verifies the
actual signer output and rechecks current authority and expiry after signing.
Commit independently rechecks the grant, selected authority identity/recording
boundary, unchanged facts/holder binding, lineage, validity bounds and reserved
status index. It persists the exact artifact and status allocation atomically.
It does not claim that original role facts were reviewed again.

The same complete operation identity returns the committed bytes without signing
again. A changed identity is rejected; competing operations cannot fork one
parent. A COMMIT error returns no credential and requires reconciliation using
the retained operation UUID. `ReconcileLifecycle` retrieves exact committed bytes
even after grant expiry or revocation; retrieval establishes no current validity.
Do not recover an ambiguous outcome by choosing a fresh operation UUID.

For the dedicated acceptance exercise, `SUPERSEDE` applies to a derived
credential: successor insertion and predecessor revocation occur in one
transaction, preserving the primary attestation and valid successor. Direct
root supersession is refused. Explicit root withdrawal revokes all derived
artifacts; explicit derived-lineage withdrawal revokes its descendants without
revoking the primary. Reinstatement remains unavailable. The existing publisher
includes every committed lifecycle slot and refuses incomplete sources. Missing
root or child status allocations resolve as unknown, rather than good standing.

The production review-only hold is separate from engineering integration. On
December 9 UTC the existing case-specific issuance grant was withdrawn for a
technical readiness hold; independent evidence-review access was verified intact.
An issuance grant may be replaced within the existing executed mandate only
after the actual engineering and legitimacy/readiness checks pass. No new owner
confirmation, review decision or genuine credential was created by this hold.
Private case references and the attributed hold receipt remain in the existing
protected Stage 4F directory.

Live signer inspection on December 9 UTC confirmed `issuer-prod-2026-12` selected
by the healthy production API through a read-only mount. Its registration ends
January 5, 2027 at 15:10:59.940584 UTC, with the existing 86,400-second claim cap.
The older October registration ends December 10 at 00:00 UTC and is retained,
unrevoked, for historical material. Its expiry does not require Tara to accelerate
adjudication or enable genuine issuance. Future rotation remains a separate
technical continuity operation before the active registration ends.

The local regression includes actual lost-COMMIT-response injection, renewal
after both parent credential and prior signing registration expiry, independent
signing keys, retry/race/rollback checks, source immutability, hostile default
ACLs, and incomplete-status rejection. Holder-proof fixtures use the issuer
challenge's database time instead of the host clock. The complete Go package
timeout in CI is now a bounded 300 seconds to accommodate the additional
database security scenarios; assertions and security checks are unchanged.

This checkpoint is engineering evidence. Production migration application,
genuine lifecycle execution, actual independent adjudication, holder retention
and verifier interactions remain distinct acceptance requirements.


### Canonical application preview digest boundary

Holder-local preview `id`, `credentialFingerprint` and `requestHash` use exactly
64 lowercase hexadecimal characters. The preview builder explicitly re-encodes
the existing SHA-256 bytes; the ticket-ID preimage and full credential/request
byte inputs remain unchanged. Protocol-specific encodings, including JOSE
`sd_hash`, retain base64url. Strict native and JavaScript consent validation is
unchanged; encoded digest text must not be rehashed to manufacture another value.

The boundary correction addresses a requirements-propagation miss: the earlier
preview reused the protocol digest serializer, while native consent required
canonical application hex. Separate fabricated parser fixtures and declined-only
producer checks did not establish the positive integration path. The targeted
regression now feeds actual producer output through native validation and the
receipt validator, with no claim that a synthetic receipt proves human consent.
The issued credential, holder key/vault and retained replay history are preserved.

The MCP-03 handoff adapter consumes these same canonical preview fields and
preserves them without another representation conversion. Its tenant/transfer
references and signed-request context commitment retain their separate protocol
encodings. Actual producer/adapter/native-parser/receipt tests cover this path;
the existing JavaScript-to-Go workflow test also checks downstream acceptance.
