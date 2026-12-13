# Stage 4F governed portable publication

Implementation checkpoint; genuine organizational authority, disclosure approval,
publication activation and genuine lifecycle acceptance remain separate gates.
This extends [Stage 4D](stage4d-portable-trust-status.md) and its pinned profiles;
it does not change verification policy or activate a namespace during deployment.

```mermaid
flowchart TB
  A[Existing authority journal] --> S[Publisher lease and locked source snapshot]
  B[Committed credentials and status allocations] --> S
  C[Approved scope and registered public root] --> S
  S --> E[Existing authority and portable trust engines]
  K[Existing restricted signing custody] --> E
  E --> O[Commit immutable signed outbox intent]
  O --> D[Commit durable external attempt]
  D --> V[Immutable version artifacts]
  V --> R[Raw JWT aliases]
  R --> P[Conditional atomic latest pointer]
  P --> Q[Origin read-back and durable confirmation]
  Q --> I[Independent bulk acquisition or offline transfer]
```

`internal/portablepublication` projects one expressly selected authorization using
the existing authority journal/projector, registered issuer keys and reconciled
committed status slots. No private authorization identifier, reviewer identity,
claim evidence or holder data is projected. Public organization identifiers and
the scope itself require genuine disclosure approval before activation.

The original RS256 credential profile, RFC 9901, pinned SD-JWT VC draft-18 and
OAuth Token Status List draft-21 remain unchanged. Trust/status token types are
distinct. Existing Go and JavaScript independent engines remain authoritative.
The same existing signer has separate bounded trust/status methods, with no
generic signing endpoint. Its actual public key must match the registered root.
Expired historical credential keys retain their original windows; the current
publication root must be eligible. A fresh packet lasts at most 1,800 seconds,
with the existing inclusive 900-second freshness boundary. Temporal rounding is
conservative: effective starts round up and ends round down.

Migration 000025 requires a fresh request/claim-scoped issuer mandate for genuine
portable issuance, even when an older organization assignment exists. Migration
000026 adds approved immutable publication configurations, one active scope
pointer, a non-cycling version sequence and an immutable publication outbox.
Neither migration creates authority, a grant, a scope, a role or public material.

The dedicated publisher has one connection and bounded function EXECUTE only;
`operations/portable-publication-privileges.sql` checks its role characteristics.
The normal API runtime receives no publication powers. The publisher's single
connection holds a PostgreSQL session advisory lease across separate source,
intent, external publication and confirmation transactions. Process/connection
loss releases the lease. An uncertain unlock closes the session before pooling.
Source locks and the existing authority recording boundary remain held until
the exact signed intent commits. Database clock, source revision, authority
position and sequence floors are checked; failed allocations are not reused.

## Distribution and recovery

`cmd/publish-portable` runs once, has a 120-second execution bound, starts no
listener and emits only an outcome and version. It requires a separate restricted
service environment, verified private database TLS, the registered signer mount,
the existing Spaces client and an explicitly approved `portable/` namespace.
It is included in the application image but is never invoked by its ordinary
entrypoint. Scheduling, credentials and scope activation are controlled operations.

The distributor writes `versions/trust-N.jwt` and `versions/status-N.jwt`
create-only, accepting an existing version only when its bytes match exactly.
`trust.jwt` and `status.jwt` are individually atomic, revalidating raw aliases.
They are **not** a multi-object transaction. `latest.json` supplies the atomic
bulk view using the existing Stage 4D `trustFile`/`statusFile` contract. Its update
uses origin ETag compare-and-swap. ETags are concurrency tokens, not proof of
cryptographic integrity. Every artifact is authenticated with the existing
portable trust engine, and completed writes are reconciled by exact origin bytes.
Immutable artifacts may be cached; mutable aliases/pointers must revalidate.
Consumers still enforce their own freshness and retained version floors.

The attempted marker commits before the first external write. A lost response,
partial artifact write or failed confirmation leaves the exact intent pending.
Retry reconciles those bytes instead of generating competing bytes at that
version. A stale pending intent may be authenticated historically to settle an
ambiguous outcome, then immediately replaced with a fresh source snapshot.
Historical inspection is not current credential reliance. Higher remote versions,
same-version different bytes, decreasing issue times and clearing any known
revocation bit fail closed, including after database recovery. Corrupt/conflicting
remote state requires governed reconciliation; never reset counters to make it
pass. Root transition is blocked until the pending intent is reconciled.

An actual private diagnostic in the existing SFO3 bucket confirmed create-only,
stale-update denial, matching-ETag update and subsequent deletion/absence. No JWT,
claim or private record was uploaded. This is measured provider behavior, not
inferred S3 compatibility: DigitalOcean's [Spaces API reference](https://docs.digitalocean.com/reference/api/spaces/)
does not list the conditional headers under PutObject. The bounded
`cmd/check-publication-store` probe remains available before materially changed
provider configuration. It touches one random private diagnostic object outside
trust namespaces and records cleanup. No additional service or dependency is
introduced.

## Publisher dependency applicability

### December 13 release-security correction

The integrated PR #163 release failed closed on five additional standard-library
advisories: GO-2026-7037, GO-2026-7039, GO-2026-7049, GO-2026-7051 and
GO-2026-7052. The official Go vulnerability records identify Go 1.26.12 as the
fixed release on the 1.26 branch. The latter two records also identify
`golang.org/x/net` v0.64.0 as fixed. The release compiler and CI build/SBOM
contracts are therefore pinned to 1.26.12, with x/net at v0.64.0.

No advisory allowlist exception is added. The ten historical applicability
dispositions below remain scoped as documented; patched binaries must still
pass the existing API and publisher release-security gates. This correction
does not enable the dormant publisher or any genuine issuance permission.

Primary records (checked December 13, 2026):
[7037](https://vuln.go.dev/ID/GO-2026-7037.json),
[7039](https://vuln.go.dev/ID/GO-2026-7039.json),
[7049](https://vuln.go.dev/ID/GO-2026-7049.json),
[7051](https://vuln.go.dev/ID/GO-2026-7051.json),
[7052](https://vuln.go.dev/ID/GO-2026-7052.json).

### Historical scan and retained applicability dispositions

The Go 1.26.11 Linux publisher binary was scanned with govulncheck 1.9.0.
Its ten advisory IDs match the previously documented
[MCP-01/API baseline](../validation/mcp01/integration-review.md); this is not a
zero-vulnerability or patched-dependency claim. No dependency was changed.
Two applicability conditions were rechecked for the new executable:

- GO-2026-5004 conservatively reports `Sanitize`/`SanitizeSQL`. Publisher queries
  are fixed, parameterized statements, contain no dollar-quoted SQL literals and
  do not request simple protocol or accept arbitrary SQL. The advisory's combined
  required conditions are absent. Trusted migration PL/pgSQL is executed by the
  owner separately, never through the publisher.
- GO-2026-5764 conservatively reports 116 generated AWS symbols. The publisher
  performs ordinary `GetObject`/`PutObject`, with no EventStream operation or
  caller-selected S3 operation. The private probe additionally deletes its own
  diagnostic object. This does not enable an EventStream decoding response path.

The remaining eight IDs have no symbol-level finding in this binary. Server-side
PostgreSQL wire decoders are not used by this PostgreSQL client. A separate CI
publisher binary scan preserves these precise dispositions and fails on new IDs;
the existing API scan and targeted blocked advisories remain unchanged. Reassess
if SQL, protocol modes, storage operations or transport change. Full scan streams
are retained privately/with CI evidence; no historical scanner exception is used.

## Remaining activation and lifecycle gates

Local engineering/tests do not establish genuine authority or lifecycle success.
Before activation, confirm the fresh authority and public scope, Tara's actual
adjudication, holder binding/consent, current signer, operational refresh/monitoring,
provider probe evidence and recovery checkpoint. A five-minute refresh schedule
must be operationally validated; no schedule is activated by this checkpoint.
The publisher occupies one of the existing four operational database slots, not
an additional application pool. Existing legacy public trust files are untouched.

Renewal/supersession integration, human holder/reviewer interactions, genuine
two-context verification and the F-AC01–F-AC21 scorecard remain outstanding.
No lifetime assurance, unconditional offline currency, stateless rollback
protection or genuine MCP service is claimed.
