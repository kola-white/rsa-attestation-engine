# IR-04 — production pool controls and migration readiness

Production remains authoritative on the original PostgreSQL 16 instance. This
increment does not migrate data, activate genuine portable trust/status, issue
credentials, or expose MCP. IR-03 managed compatibility acceptance is retained.

## Pool budget and implementation

| Consumer | One deployment | Full overlap |
|---|---:|---:|
| API database/sql | 4 | 8 |
| API pgxpool | 4 | 8 |
| Kratos | 6 | 12 |
| Courier | 4 | 8 |
| Total application | 18 | 36 |
| Operations | 4 | 4 |
| Spare | 7 | 7 |
| Maximum budget | 47 | 47 |

Managed PostgreSQL allows 50 connections, including three reserved slots. The
previously configured target API/identity role limits of 16/20 bound the full
application overlap; operations have four slots. Provider clients and abnormal
long-lived connections must fit the seven-slot reserve. No unbounded deployment
replicas are authorized. Separate databases remain `evt` and `evt_kratos`.

`internal/httpapi/database_pools.go` caps both actual pool objects, including DSN
attempts to increase pgx maximum/minimum. A fifth concurrent connection times out
in isolated tests. Startup logs expose only the two numeric effective caps.
Kratos/Courier use separate protected DSNs: `max_conns=6` / `max_conns=4`, both
`max_idle_conns=2`. Existing identity credentials, database hosts and TLS options
are preserved. Runtime accounts remain non-administrative.

Effective identity-pool evidence uses the exact Kratos 1.1.0 dependencies:
ory/x 0.0.614 and pop/v6 6.1.2-0.20230318123913-c85387acc9a0. Runtime `Stats()`
reported maxima six/four; held transactions exhausted each pool and the next
transaction timed out. Production inspection checks the running container DSN
parameters without printing its secrets. This is not a claim that a new metrics
endpoint exposes private Kratos SQL statistics. Production is not load-saturated.

## Recovery controls and limitations

`operations/recurring-recovery.py` runs on the existing source host. A ten-minute
systemd cadence creates a cluster-wide PostgreSQL 16 physical checkpoint with
WAL, manifest checksums, bounded transfer rate and timeouts. No slot, database
configuration or production row is changed. Only the public recipient certificate
is on the server. CMS AES-256-GCM / RSA-OAEP-SHA256 encrypts the stream before it
reaches disk. A separate encrypted archive covers application configuration; the
issuer private key is deliberately excluded. Errors stay in root-only files.
Receipts are published only after completed encryption and fsync. Concurrent runs
are denied. Retention keeps the last four plus seven daily/four weekly checkpoints;
cleanup is confined to recognized complete artifacts in the new recovery directory.
The original IR-02 archive is preserved.

A two-minute source monitor checks age and ciphertext integrity. The approved Mac
receiver runs every two minutes while the Mac is awake and connected, downloads
only encrypted artifacts over pinned SSH, bounds local retention using the same
checkpoint policy, and verifies hashes before accepting
receipt. Logs and JSON health files support operator inspection; no external alert
service is provisioned. A failed source/receiver timer or an age over 900 seconds
requires operator action. This is not unattended commercial availability: a sleeping,
disconnected or lost Mac interrupts off-host coverage. Key escrow and issuer signer
recovery remain separate prerequisites. Neither a green timer nor a completed
backup alone demonstrates RPO or full-service RTO.

Owner objectives: RPO ≤15 minutes; RTO ≤4 hours, internal pilot objectives accepted
December 4, 2026. Provider supports a seven-day recovery window, but the last
owner observation (December 5) showed no available backups or usable PITR point.
Actual availability, recoverable-point lag and managed/full-service restoration
remain acceptance checkpoints. No paid restore cluster is authorized.

## Validation

Initial Go run: 523 passed before failures; disposable PostgreSQL exhausted its
256 MiB temporary volume and entered recovery. The first new malformed-DSN test
also exposed deferred parsing in database/sql; eager sanitized parsing fixed it.
The isolated volume was replaced with a bounded 1 GiB fixture. Final Go run:
**577 tests/subtests passed**, no failures. Pool race tests, vet and API build
passed. Local Node client tests: **48 passed**; credential/device handlers:
**10 passed**; Expo TypeScript: zero diagnostics. Initial sandbox tsx IPC denial
was resolved by rerunning outside the sandbox; this was not an application failure.
Three recovery tests cover retention, age/integrity/future evidence and unsafe paths.
Remote CI independently reruns the established Stage4B–E and MCP isolated Node20
suites; terminal results belong in the PR closure record, not assumed here.

Fresh checkpoint: 31.07 seconds, encrypted database artifact 7,147,765 bytes;
off-host receipt verified 36.5 seconds after backup completion. Network-isolated
local PostgreSQL 16 restoration verified the physical manifest, WAL recovery,
both database inventories and unchanged protected historical fingerprints. Measured database readiness was 1.12 seconds; restore and validation took 2.45
seconds. The private report retains the detailed recovery evidence. This
validates this checkpoint, not all future checkpoints or full-service recovery.

## Reproducible operations

All commands below require the already-approved operator context. Never print
`.env`, connection strings, backup plaintext, Keychain output or raw service logs.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 apps/evt-api-go/operations/test_recurring_recovery.py
# Existing source host, root-only configuration:
python3 /opt/cvera/recovery/ir04/recurring-recovery.py --config /opt/cvera/recovery/ir04/config.json health
systemctl status cvera-recovery.timer cvera-recovery-health.timer --no-pager
# Approved Mac, receiver health and ciphertext only:
python3 ~/Cvera-Recovery/ir04/operations/recovery-pull.py
```

`pool-rollout.py stage` records protected prior images/configuration and stages the
separate Courier DSN before the required Compose variable reaches main. It does
not restart services. `activate` recreates only Kratos/Courier and checks readiness;
identity readiness failure triggers rollback. `rollback` restores prior API images
and identity DSNs without changing the authoritative database. Operators must also
check API/public authorization and protected fingerprints after either action.
No secret rollback artifacts belong in Git or public PR comments.

Durable private evidence: `~/Cvera-Recovery/ir04/`; final Git/CI/deployment evidence
and the individual 18-point closure scorecard are attached to the PR. See
[migration and rollback procedure](../../operations/ir04-migration-readiness.md).
