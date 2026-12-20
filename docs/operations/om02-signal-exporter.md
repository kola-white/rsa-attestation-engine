# OM-02 metadata signal adapter

`ops-signal` observes existing native evidence. It does not run backups, change
schedules, initialize trust, activate a connector, read cloud credentials or send
network requests. Its output is suitable as the input to the separately governed
CloudWatch `PutMetricData` transport.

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

The command emits a bounded CloudWatch request with no backup identifiers, paths,
account records or source errors. It writes only fixed diagnostic categories to
stderr. An unavailable/unhealthy observation still exits successfully so that a
transport does not suppress the failure packet. Invalid invocation/output failure
is nonzero. Never treat exit zero as an operational-health assertion; inspect the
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
