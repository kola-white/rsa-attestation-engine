# Recovery exception execution boundary

The existing recovery guard is a prerequisite for production-risk work, not a
blanket stop on engineering. No category below grants authority to perform an
otherwise unauthorized action.

| Activity | Recovery exception handling |
| --- | --- |
| Isolated development, synthetic tests, CI, builds, review | Continue without production credentials, data or destinations. CI publication of a build artifact is not production deployment. |
| Read-only production diagnosis | Continue through approved authenticated channels; retain redacted observations. Do not treat observed service health as recovery acceptance. |
| Recovery mechanism remediation | Permit bounded correction of the backup runner, its private local installation and explicit reconciliation of a failed read-only backup. Preserve incomplete artifacts, original diagnostics, marker and review evidence. Verify exact source, locks, recipient, destination and credentials before resuming creation. No restore, protected-data mutation or guard waiver is implied. |
| Production mutations affecting protected records, credentials, trust, persistent state or service continuity | Require the existing current production recovery evidence, observation age <=300 seconds, advancing backup age <=900 seconds, ciphertext integrity, no review marker, and applicable resource/authority safeguards. Recheck immediately before mutation. |
| Commercial activation or genuine external transactions | Require the same recovery safeguards plus the activity's actual consent, authority, trust freshness and activation prerequisites. Installed-disabled status never waives production safeguards. |

## Bounded runner correction

`operations/managed-recovery.py` uses the existing native credential helper's
supported `pg_dump` program and `--file` option. A private FIFO carries each
dump directly to the existing OpenSSL CMS recipient. No plaintext dump lands on
disk, no credential is exported, and no shell escape is invoked. Database
sources, roles, configuration archive scope, Keychain helper, destination,
encryption recipient, 600-second creation schedule, 120-second observation
schedule and 900-second freshness threshold remain unchanged.

Both producer and encryption success, the helper's explicit success/cleanup
acknowledgement, the complete artifact set and matching ciphertext hashes are
required before a COMPLETE receipt and latest pointer are written. Partial
artifacts remain incomplete. A failure retains diagnostics and sets the review
marker; a scheduled retry never clears it. Existing markers must be explicitly
reconciled before resumed creation. The same driver and child locks prevent
overlap. Only a recorded dead tunnel with a refused loopback port may be retired;
live, bound or uncertain processes are not replaced.

For a marker reconciliation, identify the exact failed attempt, verify absence
of a complete receipt and running producer, preserve and hash its ciphertext and
diagnostics, verify the last accepted checkpoint's integrity, and record the
read-only failure's disposition. Archive the original marker with that review;
do not delete incomplete evidence. Any ambiguous completion, recipient or
integrity issue remains blocked. Creating the next routine checkpoint does not
repeat a restore exercise or reaccept historical work.

The Mac must remain awake, connected and able to access its existing Keychain
and private SSH tunnel during an applicable production operation. A bounded
`caffeinate -i` assertion covers creation only; lid closure, forced sleep,
network loss and unavailable Keychain remain real dependencies. The existing
independent missing-heartbeat alarm detects absence; it cannot create a backup.
Do not claim unattended coverage while that dependency is unavailable. No
provider PITR freshness is inferred from a logical backup or old restore proof.

This is a Mac-side operational correction. API, database configuration, holder
runtime, issuer material, trust anchors, monitoring infrastructure and MCP-03
activation are unchanged. The narrow CI path classification skips the unsafe
and unnecessary production API rebuild while retaining the full CI/security
suite. Runtime deployment and current recovery acceptance require separate
actual evidence after integration.

## CI compiler advisory disposition, December 22, 2026

The required unchanged CI suite surfaced updated `domutils` input-complexity
advisories while validating this correction. This is an actual security-gate
dependency, not a report redesign or reopening of accepted OM-03 runtime work.
The fixed MJML input has no untrusted HTML/XML, external includes, feed parsing,
user selectors or customer strings. Dynamic escaped values enter only the
already-compiled HTML in Python, without invoking these dependencies.

The two high findings are
[removeSubsets complexity](https://github.com/advisories/GHSA-42h4-gpjh-8xhf) and
[nested feed expansion](https://github.com/advisories/GHSA-67qx-9g9r-35qr).
Four related moderate findings concern recursive traversal/text extraction and
position comparison (`GHSA-qx47-vpjg-465w`, `GHSA-f3vc-4w2g-4762`,
`GHSA-5pwf-qwq7-cwxj`, `GHSA-pvqx-4ghw-x6gp`). Upstream identifies 4.1.0 as
patched but explicitly warns that Cheerio 1.2.0 is incompatible with domutils 4.
Do not force an incompatible major dependency override.

The disposition is limited to these named advisories and the exact SHA-256
of the reviewed static MJML and fixed compiler entry point. Those hashes are
enforced by the audit gate; changed inputs require review. Unknown advisories,
unreviewed high classes and every critical finding still fail. No assertion of
patched dependencies is made. The compiler is build-only and none of its
dependencies enters the Lambda, API or native recovery runner. Existing parse5
patching, fixed-toolchain validation, strict compilation and byte-identical HTML
checks remain enforced. No production deployment or report send is required.
