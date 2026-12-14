# MCP-03 implementation checkpoint

Authorized December 13, 2026 against production baseline `6df62c9`.
A1/A2 are accepted and closed; their documented residual PITR limitation is not
reopened. Owner separately confirmed Apache-2.0 distribution metadata alignment.

Scope is the REQUIRED NOW work in the existing MCP-03 proposal. No further
feasibility work. No billing, paid entitlements, enterprise sales, LinkedIn code,
new infrastructure or expenditure. External activation, account registration,
marketplace submission/publication and outreach remain separately gated.

Tara's independent adjudication and the genuine issuance hold remain protected.
Engineering uses isolated synthetic material until genuine acceptance is possible;
synthetic acceptance never establishes a genuine gate.

## Implementation order

1. Shared bounded encrypted PostgreSQL state and recovery epoch; no production
   schema application or permissions enabled by source changes.
2. Maintained OAuth authorization-code/PKCE implementation, resource/audience
   binding, account connection and session revocation using existing identity.
3. Shared transaction/holder handoff/reference/receipt service invoking the
   existing holderpresentation and portabletrust engines.
4. Official SDK Streamable HTTP adapter and ordinary API access to that service;
   preserve the local MCP-01 stdio synthetic contract.
5. Self-service holder/client workflow, operational freshness/limits/privacy
   instrumentation, publication materials and scoped conformance/security tests.

OAuth protocol processing uses Ory Fosite rather than new protocol/crypto code.
Only authorization code, S256 PKCE and refresh/revocation are in scope; password,
implicit, client-credentials and issuer powers are excluded. Secrets and raw
presentations never enter agent-visible tool arguments or ordinary logs.

## Acceptance tracking

All nine AC-M3 gates remain open until their evidence is captured. Implementation
completion, submission readiness, actual publication and final M-3 acceptance
are distinct. Actual platform approval and independent human accessibility cannot
be manufactured by tests. Genuine credential coverage and acquisition remain an
explicit launch dependency, not a reason to block independent engineering.

Current branch: `feat/mcp03-accessibility`. No MCP-03 production changes yet.

### Checkpoint 1 — state and OAuth foundation

Implemented migration29 (disabled), authenticated encrypted state with revision
checks/replay tombstones and bounded retention/storage, plus Ory Fosite
authorization code/S256/resource binding, explicit browser connection, public
client registration, refresh rotation/reuse revocation and revocation endpoints.
These handlers are not yet mounted in the application. Integration with the
shared verification/holder workflow remains in progress.

Real isolated PostgreSQL/TLS race tests pass for the connection flow, decline,
wrong resource/PKCE, code concurrency, JWT passthrough denial, encryption,
hostile default grants, rollback, stale writes, ciphertext rollback and epochs.
CI explicitly supplies the connector test database; no production DSN fallback.
Dependency security scope is recorded in `docs/security/mcp03-oauth-dependencies.md`.

Engineering gates remain incomplete. No genuine/publication/accessibility gate
is satisfied by these synthetic tests.

### Checkpoint 2 — shared presentation workflow and transport

Implemented `internal/presentationaccess`: tenant-bound idempotent provisioning,
signed four-minute requests, private holder selection against trusted credential
facts, short-lived one-use transfer capabilities, consent-preview binding,
reference-only submission and atomic terminal verification/receipts. Verification
uses the existing holderpresentation/portabletrust engines. Authenticated trust
high-water marks persist even when a presentation fails. Missing retained trust
fails closed; ordinary requests do not initialize it.

The final verification rechecks current trust/status after upload. Positive output
follows the durable receipt/transaction commit. Concurrent/restarted calls and an
uncertain successful commit reconcile the original point-in-time result, never
assert new current validity. Raw presentations are deleted after terminal commit;
authorized claims remain in a bounded encrypted private receipt. AI outcomes
contain technical checks and references. An interaction receipt is not remote
proof of human consent; the verifier reports `NOT_OBSERVABLE`.

`internal/connectorapi` provides three official-SDK Streamable HTTP tools and
equivalent ordinary HTTP operations over that same service. Resource-bound OAuth
principal/scopes supply the tenant. Raw credentials, trust and caller-selected
principals are excluded from tool inputs. Defaults bound transport messages to
8 KiB, global admissions to 2/s with a 16-request burst, each active integration
to 10 requests/minute with a 10-request burst, and the in-memory limiter map to
1,024 entries. These are source pilot ceilings; useful sustained capacity and
operating-cost acceptance still require measurement. Database bounds remain
10,000 records/64 MiB by default, independently limited by disabled owner control.

The optional holder-local MCP modes reuse the established private configuration,
vault, native interaction receipt and genuine evaluator. Recipient, purpose, AI
client and disclosure policy are bound into the signed request and visible in
the native preview. The adapter converts the original engine's base64url ticket
hashes into the native receipt's hexadecimal representation, then rechecks the
view against a fresh original engine ticket before release. Existing modes and
MCP-01's synthetic boundary are preserved. Normal MCP operations refuse missing
holder state. This is not yet a complete self-service holder installation flow.

Validation on December 13, 2026:

- Full `go test -race ./... -count=1 -timeout=300s` passed with both integration
  database variables pointing exclusively to the disposable loopback PG16
  fixture. This includes existing HTTP/database integration and MCP-01 packages.
- New persistent workflow tests passed for tenant/holder isolation, context
  substitution, proof possession, concurrency/restart, uncertain commit,
  mid-workflow revocation, status rollback, missing trust and genuine hold guards.
- The existing JavaScript credential/request engine produced a native preview
  accepted by the Go workflow, including Unicode recipient context.
- Independent SDK TLS tests passed for tool discovery/structured outputs,
  shared API behavior, scoped provisioning, forbidden raw inputs, authentication
  metadata, origins, message bounds and free-use throttling.
- OAuth tests additionally passed for CSRF, account changes, explicit revocation,
  consent replay and rejection of JWT/JWKS/remote-request parameters.
- Existing network-isolated Node 20 Stage 4F policy regression passed 20 cases,
  54 matching evaluations, five local CLI checks and five publication projection
  scenarios. Its evidence explicitly states no genuine authority demonstrated.
- Five Node context/interaction-receipt tests, scoped Go vet and diff checks pass.

### Remaining engineering and acceptance

These modules are not mounted in the production application. Migration29 is
source-only and disabled by default; no production data, permissions, config,
deployment, trust material, credentials or review assignments were changed.

Remaining engineering includes the existing-identity application bridge and
private holder HTTP/UI onboarding/receipt flow; actual credential-facts binding;
explicit state installation/recovery tooling; fixed-profile retrieval and
recurring publication/freshness monitoring; privacy-safe operational accounting;
load/soak/recovery validation; and complete distribution/policy/review materials.
Production wiring must enforce the genuine foundation and issuance hold without
granting issuer permissions. An OAuth connection cannot perform holder actions.

A database restore must not silently restart replay/trust history: disable the
connector, reconcile recovery epoch and protected trust/version floors and
invalidate/reconcile affected grants before separately authorized reactivation.
Ciphertext/revision tests do not prove detection of an entire database rollback
under an unchanged epoch. This recovery procedure/tooling remains a connector
release gate; it does not reopen accepted A1/A2.

All nine AC-M3 gates remain open. Actual genuine foundation/coverage, human
consent, independent external use, publisher/policy verification and platform
approval/publication require their real evidence. No new owner licensing decision
is pending: Apache-2.0 alignment is applied; third-party licenses are preserved.

M-3 Accessibility → M-2 Adoption → M-1 Dependency → M-0 Monetization → M+.

### Checkpoint 3 — application integration

The existing application now has opt-in MCP-03 wiring through an owner-protected
configuration file. Empty configuration preserves the existing routes and starts
no connector workers. Invalid configuration blocks connector routes while keeping
the existing application available. No production configuration was installed.

New components bind browser identity to verified Kratos cookies and existing
active canonical accounts; bind holder selection to immutable issuance facts
and original adjudication timestamps; provide private holder/receipt/connection
pages; and add cancellation, bounded receipt deletion and client disconnection.
No account, reviewer assignment, issuer grant or credential is created by them.
The existing Cvera login has a constrained, short-lived return to OAuth consent.

Owner-controlled genuine readiness is disabled by default and checked again
inside final transactions. Identity queries reuse the reserved transaction and
existing pool; a one-connection regression covers pool starvation. Request-local
token checks revalidate queued/reconciled client access inside the same state
transaction. Disconnection invalidates old grants so explicit reconnection cannot
rearm them. Holder withdrawal is allowed independently of request-key expiry.

A fixed-profile consumer refreshes authenticated public trust/status through the
existing engine, with no credential or human decision. It commits authenticated
high-water observations, including a newer trust descriptor received with bad
status, refuses missing state, follows no redirects and bounds transport/time.
Monitoring respects signed expiry, status TTL, policy ages and root validity.
Sequential refresh and expired-copy cleanup workers use the existing process and
pool. Cleanup can remove expired connector copies while readiness is held; it
cannot delete original protected records or reset history. Production scheduling
and recurring publisher activation have not occurred.

The full Go race suite passes with both isolated PG16 integration fixtures,
including the existing HTTP/database tests (HTTP package 211.839s). New coverage
includes the composed application hold, identity/private boundaries, readiness
withdrawal, expiry cleanup, public refresh, disconnect/reconnection, queued access
and private history after revocation. Nine web login-return/auth privacy tests,
five native context/receipt tests and Expo typechecking pass. Linked binary and
main-source security applicability are documented separately; final committed
release scans and CI remain required. This is a source checkpoint, not deployment
or final M-3 acceptance.

Remaining independent engineering includes complete self-service holder
installation/transfer, explicit initial-state/recovery tooling, recurring
publisher integration, privacy-safe usage accounting, capacity/soak and recovery
validation, publication/review materials and final CI/release integration. Real
genuine foundation/coverage, independent participation and publication remain
separate gates. OD-01–OD-03 are accepted as referenced by the owner; no new
licensing or implementation approval is requested.

### Checkpoint 4 — explicit state control and recovery fencing

Owner-only initial installation now records an immutable installed marker and
authenticates the public profile before persisting its first trust checkpoint.
It commits disabled. Exact initial-commit reconciliation cannot recreate missing
history. Normal application startup still cannot initialize state.

The external protected epoch fence blocks every connector route and worker after
a recovery change, including old processes facing restored readiness rows.
Explicit preparation/fencing/checkpoint/archive/recovery commands preserve the
encrypted source namespace, merge independently retained trust floors, require
authenticated current public material, re-encrypt only connector records and
invalidate all old grants/challenges/integrations. Private receipt contents and
expiry dates remain unchanged. Recovery commits held with genuine readiness
false; exact uncertain-commit reconciliation cannot apply a historical intent.
No restoration, installation, configuration or production activation occurred.

The existing publisher already supports stable signed JWT aliases alongside its
atomic version pointer; targeted source inspection confirmed the consumer's
configured endpoints match that contract. No publisher redesign was needed.
An expired request broker can no longer prevent application startup for private
history/withdrawal; current broker/root windows remain mandatory for new work.

Seven targeted Go race-test packages pass against the existing disposable local
PG16 fixture, covering protected owner files, namespace recovery, old-epoch
denial, exact reconciliation, receipt preservation and unchanged protected
synthetic markers. These tests are not a production restoration or genuine
human acceptance. See `docs/operations/mcp03-state-control.md` for the procedure
and the explicit limit: a database alone cannot detect rollback when its epoch
and external fence are both restored. No accepted A1/A2 finding was reopened.

Remaining engineering and the real human/platform gates listed at checkpoint 3
continue; no M-3 gate is declared complete by this source checkpoint.

### Checkpoint 5 — holder setup, bounded operation and offline packaging

The private holder page can download an account-specific public-key/policy
profile. A native setup adapter compares it with a separately fetched fixed
Cvera HTTPS template; incoming requests cannot install roots, broker keys or
endpoints. Initial holder state is explicit, genuine-policy/key-bound and
marker-protected. Existing holder state/vaults are reused, never reset.

Per-request preparation now produces the existing offline broker's configuration
without staff editing transaction maps. The existing broker authenticates the
request, invokes its pinned native dialog and signs inside the network-isolated
runtime. Connected submission has no vault access, saves an exact upload hash
before transport and confirms/retransmits only the same saved proof. Profile
installation, preparation and submission have no issuance capability. Native
typechecking/building started no keychain operation or human dialog.

The existing operator publisher has an explicit fixed five-minute watch mode,
with sequential attempts and the same lease/journal/authority checks. No schedule
was activated. Encrypted UTC-day usage counters commit with workflow state,
exclude personal fields and do not double-count reconciled transactions. Synthetic,
internal, unclassified and independently reviewed external cohorts stay distinct;
no external cohort was assigned. Private aggregate reports omit pseudonyms and
evidence digests. No analytics service, payment or paid entitlement was added.

A local holder packager stages the existing runtime/helpers and license notices
without installing them. New MCP-03 distribution requires a reviewed supported
Node 24/26 LTS runtime; Node 20 evidence is compatibility-only. The Node 24.24.0
image passed all 13 isolated holder tests with no network, private mounts,
database, browser session or keychain. Its timeout executable is present. The
existing holder installation and all accepted production software remain intact.

Offline OpenAI root manifests, fixed OAuth/DCR settings, deterministic ZIP
builder, draft data/coverage contract and five positive/three negative review
cases are prepared. Exact package fields were checked against the existing
official packaging/submission references, without broad feasibility research.
The ZIP identifies itself as an engineering draft, not submission-ready. No
account registration, review credentials, walkthrough, upload or publication was
performed. The required safe sample-account arrangement remains a platform
review prerequisite; do not weaken genuine policy or substitute real-user data.

Validation: full Go race suite passed with the existing disposable PG16 fixtures
(existing HTTP integration 250.886 seconds). Subsequent targeted recovery-profile
scope tests passed. A 32-workflow/two-tenant component load run preserved receipt
allocation, tenant isolation, identical-operation busy retries and exact usage
counts; it is not a production throughput/soak claim. Thirteen native-context/
holder transport tests passed in isolation on Node 24.24.0. Scoped vet, Swift
typechecking/build and offline ZIP determinism/boundary tests passed. CI now
includes these controls and scans the dormant owner binary as well.

Remaining: final clean source/release build and security/CI disposition evidence,
complete engineering review and applicable repository/deployment closure. Actual
genuine foundation/coverage, supported-client/human self-service evidence,
production unattended publisher/monitoring acceptance, live approved policy and
support material, safe reviewer access, publisher/domain verification and actual
platform approval/publication remain separate gates. No production migration,
configuration, publisher activation, genuine issuance or Tara assignment changed.

Final engineering review found and corrected a source-only retention issue:
generic copy expiry could remove public trust high-water records during a
prolonged readiness hold. Both scheduled and write-time cleanup now preserve
that bounded public history, and reads retain its rollback knowledge after the
storage lease expires. Signature, freshness, status and key/authority windows
remain engine checks on every use. Owner recovery preserves expired public
storage metadata but still requires the matching protected profile checkpoint
and authenticated current public material. Private-copy expiry is unchanged.
This issue affected unreleased migration 29 only; no production incident or
accepted A1/A2 reopening occurred.
