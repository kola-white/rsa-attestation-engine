# MCP-03 bounded free service

These are source controls; no production connector or recurring publisher was
activated. The existing infrastructure, recovery controls, protected records,
Tara's independent review and genuine issuance hold remain unchanged.

## Publication and freshness

The existing operator-only `/publish-portable` remains single-shot by default.
Explicit `--watch` runs the same operation immediately, then at a fixed five-
minute cadence with a two-minute deadline per attempt. A single worker prevents
overlap; the existing one-connection publisher principal, database lease,
durable pending-intent reconciliation and fixed destination remain mandatory.
Failures produce `PUBLICATION_UNCONFIRMED`; only actual confirmation reports a
version. No automatic retry replaces an uncertain intent with different bytes.
Authority windows, root/issuer validity and issuance permissions are unchanged.

The API's separate consumer authenticates public material every minute and
retains high-water observations before reporting health. Signed expiry, status
TTL, policy ages and root validity are checked independently. Publisher process
liveness or a scheduled invocation is not current-material acceptance. A missed
window causes fail-closed verification/health, not an extended validity period.

Only the existing approved operator environment may run the cadence. API startup
never invokes it, receives no publisher credentials and cannot create publisher
roles or grants. Actual scheduled activation, unattended evidence and monitoring
on the production deployment remain release/acceptance work, not evidence
provided by local cadence unit tests. No new scheduler/infrastructure is needed.

## Free capacity and retention

The shared API/MCP service limits requests globally (2/second, burst 16) and per
integration (10/minute, burst 10). Private holder operations use a separate bounded
budget (2/second, burst 8) and two concurrent operations. Public holder metadata
uses 2/second, burst 8. OAuth/registration have their own stricter budgets. Body,
response, transport, job and database timeouts are bounded. These are abuse/cost
ceilings, not throughput promises or adoption targets.
The shared engine admits one expensive holder/verification operation per process;
bounded `BUSY` responses preserve the existing references/proof for reconciliation
and retry. The database serializes connector writes across processes.

The connector namespace defaults to 10,000 rows and 64 MiB encrypted payload;
it enforces owner-configured bounds in the database, including concurrent writes.
There are at most 512 registered clients and eight connections per account.
Expired connector copies are pruned every minute even while readiness is held;
an external recovery fence blocks old workers. No original claim, evidence,
issuer, reviewer or holder-binding records are deleted by this cleanup.
Bounded public trust high-water records are retained across copy-lease expiry
and readiness holds. They contain public artifacts/floors, not private credential
copies. The existing engine still checks signature, current expiry, authority
and status freshness on use; retaining a floor cannot make an old token current.

These budgets share the existing API/database pools. Saturation denies new work
and never silently drops replay/trust history or creates a paid entitlement.
Capacity/soak measurements and owner-approved operational limits must be recorded
before free external activation. No hardware upgrade or expenditure is assumed.

## Minimal adoption instrumentation

Encrypted daily counters record request creation, presentation submission/denial,
and accepted/denied final verification. They commit in the workflow transaction;
idempotent reconciliations do not increment original transactions again. Failed
authorization/protocol requests are not counted as verified transactions. A
presentation denial is an attempt, not a unique completed verification. No growth
or dependency threshold is inferred from these counters.

Counters retain only UTC day, keyed integration pseudonym, fixed event counts,
cohort label and an optional protected evidence digest. There are no names, IPs,
account IDs, raw credentials, evidence contents, claims, tool arguments, full
request references or credential fingerprints. Pseudonyms use the existing
protected reference key and generation, are not public identifiers and change
at recovery. Retention covers the current UTC day and seven prior complete days;
normal expiry cleanup removes old copies. No analytics service is introduced.

Synthetic service mode is always `SYNTHETIC`, regardless of configured cohort.
Genuine-path traffic defaults to `UNCLASSIFIED`; it is not inferred external.
An existing operator-protected `usageCohorts` mapping may label a known opaque
integration `INTERNAL` or `EXTERNAL_REVIEWED`, with the SHA-256 digest of its
accepted protected evidence (`sha256:` plus 64 lowercase hexadecimal digits).
External classification requires actual independent-use evidence, not a client
name, account assertion, tool success or engineering test. No external cohort was
assigned during implementation. Mapping changes start new buckets; they cannot
relabel earlier events. There are at most 64 reviewed mappings in configuration.

The explicit local owner command:

```text
mcp03-control usage-summary --config CONFIG --out PRIVATE_REPORT
```

reads authenticated usage records using existing owner access and writes a new
private aggregate report. It exports day/cohort totals, distinct integration
counts and returning integrations observed on at least two retained days; it
omits pseudonyms and evidence digests. It grants no access and changes no records.
Returning observations within this bounded window do not establish M-2 dependency
or longer-term retention. Restored backups/recovery boundaries can create known
measurement gaps; do not invent missing activity or equate duplicate attempts
with adoption. Independent evidence remains necessary for M-3 and later M-2.
