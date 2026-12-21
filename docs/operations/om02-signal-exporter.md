# OM-02 metadata signal adapter

`ops-signal` observes existing native evidence. It does not run backups, change
schedules, initialize trust or activate a connector. Default operation emits
metadata without credential lookup or network requests. Explicit publishing uses
the separately installed source-specific AWS SDK profile and exact writer ARN.

Build from `apps/evt-api-go`:

```sh
go build -o /absolute/protected/path/ops-signal ./cmd/ops-signal
```

The recovery source must be the existing absolute, regular, private health file:

```sh
/absolute/protected/path/ops-signal --recovery-health /absolute/protected/path/managed-health.json
```

The Linux host can observe its existing memory and disk reserve floors:

```sh
/absolute/protected/path/ops-signal --host-reserves
```

After actual owner configuration and secure credential delivery, an installed
recovery publisher may use:

```sh
/absolute/protected/path/ops-signal --recovery-health /absolute/protected/path/managed-health.json --publish --profile norstar-ops-recovery --expected-writer-arn arn:aws:iam::ACCOUNT_ID:user/norstar-ops-recovery-writer
```

The host equivalent uses `--host-reserves`, profile `norstar-ops-host` and the
exact `norstar-ops-host-writer` ARN. The SDK uses only the installed profile,
rejects ambient credentials/custom endpoints, pins the official us-west-1 AWS
endpoints, verifies the source-specific IAM identity and submits once without
automatic retries. Never supply secrets as flags. A failed or ambiguous
submission returns the fixed `OPS_METRIC_DELIVERY_UNCONFIRMED` category, not a
provider error or claimed success. Real authenticated delivery and IAM policy
acceptance still require actual operational evidence.

The command emits a bounded CloudWatch request with no backup identifiers, paths,
account records or source errors. It writes only fixed diagnostic categories to
stderr. An unavailable/unhealthy observation still exits successfully so that a
transport does not suppress the failure packet. Invalid invocation/output failure
is nonzero. Explicit publishing is nonzero if delivery is unconfirmed. Never treat exit zero as an operational-health assertion; inspect the
actual metric state and transport acknowledgement.

| Value | Meaning |
| --- | --- |
| 0 | Healthy within the specifically observed limits |
| 1 | Unhealthy / explicit review or integrity exception |
| 2 | Stale source or expired backup freshness |
| 3 | Unavailable, invalid or incomplete observation |
| 4 | Unmonitored / intentionally held (reserved; recovery never fabricates it) |

Recovery output uses namespace `NorStar/CveraRecovery`, `SignalState` and fixed
dimension `Signal=Recovery`. It preserves the 900-second backup threshold. The
native health source runs separately on its existing schedule; source age above
300 seconds is stale. The source's reported backup age advances with elapsed time
before any healthy result is emitted. The sibling `BACKUP_REVIEW_REQUIRED` marker
forces an unhealthy result. Future timestamps, incomplete fields, rehearsal data,
symlinks, excessive file size and nonprivate files cannot produce healthy output.

Host output uses `NorStar/CveraHost`, separate `Signal=MemoryReserve` and
`Signal=DiskReserve` dimensions. Floors remain 256 MiB available memory and 3 GiB
available disk. A platform without Linux `/proc/meminfo` reports memory unavailable.
These are the existing held-operation safeguards, not sustained pilot capacity.
The database reserve safeguard remains independently governed; a process-health
response or these host measurements do not prove database headroom.

Configure the external transport and source-specific machine permissions through
the approved operational runbook. Writers can publish only into their respective
namespace; they must not write the observer's external-availability metrics.
Use finite machine credentials and an established protected secret channel. Do
not use root AWS credentials, the database helper, debug logging, tokens in argv,
or permission expansion of application/database runtime roles.

The AWS-side alarms must treat missing source data as a failure/unknown condition.
An emitter cannot detect its own absence. No installed worker, actual AWS delivery,
notification receipt, steady-state capacity or OM-02 acceptance is established by
building or testing this adapter. Release through the applicable review, CI,
security, provenance and operational closeout before installation.

The Lambda collector source is `apps/evt-api-go/operations/om02/lambda/handler.py`.
Website availability measures a successful fixed HTTPS response; the CDN's cached
static content age does not make that newly performed observation stale. Dynamic
API, authentication and readiness health responses retain their 300-second
response-age checks. Missing metric observations remain independently alarmed.
It uses fixed HTTPS sources, disallows redirects, preserves individual failures,
reads SES account state through its execution role, omits unknown deadlines and
leaves readiness `UNMONITORED` in HELD mode. It reads no customer records and
cannot activate Cvera. Weekly-digest invocation remains explicitly held until
OM-03 prerequisites pass; no MJML template/email send is implemented here.

The source-bound release builder is `operations/om02/build-release.py` (relative
to `apps/evt-api-go`). It requires a clean checked-out revision and a new output
directory. It produces only the Python Lambda ZIP, Linux amd64 and Mac arm64
observer binaries, plus their source revision/toolchain/hash manifest. It reads
no credentials and uploads/installs nothing. Required CI validates the collector
and builds these artifacts; an artifact existing is not deployed acceptance.
The builder explicitly selects the accepted Go 1.26.12 toolchain for both targets
and records that toolchain; the operator's default Go installation is not used.

```sh
python3 operations/om02/build-release.py --out /absolute/new/release-directory
```
