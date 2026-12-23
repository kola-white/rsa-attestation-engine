# Existing publisher operating continuity

This changes standalone operator tools, not the API, issuance engine, authority
journal, status semantics or holder runtime. MCP-03 remains installed-disabled
until its actual activation prerequisites pass.

`publish-portable --check-authorization` makes a bounded private TLS connection
and checks only its current PostgreSQL role. It cannot prepare, sign or publish.
It rejects unbounded, expired or insufficiently remaining login windows,
membership, inheritance, superuser, creation, replication and RLS-bypass rights,
and any connection limit other than one. The production actor is always the
existing `cvera_portable_publisher`; no caller can choose a different role.

Normal single-shot and existing five-minute `--watch` attempts additionally
require `PORTABLE_PUBLICATION_RECOVERY_HEALTH`, an absolute private native-health
file. The existing native recovery validator checks actual time and the entire
120-second job budget against the unchanged 300-second observation and
900-second backup limits. Missing, stale, future, malformed, nonprivate or
review-required evidence denies publication. A healthy transport never makes an
old backup current. The runtime must enforce the 64MiB worker memory ceiling;
admission preserves the 256MiB host floor after that allocation and the existing
3GiB disk floor. One connection and the existing transaction/outbox/ambiguity
reconciliation remain unchanged. No indefinite database session is introduced:
the pool closes after each attempt, with a finite admitted login window.

The existing Mac health observation is forwarded every 120 seconds over the
already-approved pinned SSH channel, without a database credential lookup.
`recovery-health-transport.py --send` forwards only validated recovery metadata,
never credential evidence, customer records, secrets or logs. It preserves the
source observation time and advancing backup age. A local review marker forces
negative health. The fixed root-only `--receive` command atomically writes the
bounded observation into the pre-established private directory owned by UID
65532. Mount that **directory** read-only at `/run/cvera/recovery`, so file
replacement is visible; binding a single inode would retain stale bytes.
This adds no listener, public route, AWS resource, subscription or IAM grant.

Keep publisher secrets in its existing root-private environment file; rotate
the expired setup credential using a new finite service credential and preserve
the old credential/history as retired. Deliver no secret in arguments, logs,
chat or public evidence. Use the existing supervised host, fixed destination,
read-only signer/CA mounts, bounded CPU/memory/logging and exact validated binary.
The machine credential expiry and rotation remain explicit operational actions,
monitored using existing controls. Do not describe an isolated publication as
sustainable service acceptance. The Mac availability dependency remains real;
loss of its source observation must hold publication and cannot be waived.

`mcp03-control validate-config --config CONFIG` reuses the existing strict
private configuration/key consumer and returns only structural validation. It
does not connect to a database, install or reset state, establish issuer
authority, prove current signed-material freshness, or activate a connector.
Use it on the prepared broker successor while preserving epoch, generation,
state/OAuth/reference secrets, trust anchor, policies and original files.

CI retains the exact Linux amd64 publisher and control binaries, source commit,
hashes and run ID as `cvera-continuity-tools-SHA`. Download only after the exact
revision's full required CI/security checks pass, verify every hash, install into
private versioned paths and retain deployment provenance. Only changes confined
to these non-importable standalone `main` packages and previously recognized
operational paths skip the unnecessary API rebuild. Shared Go code, build and
dependency inputs, or unknown paths still require API deployment. Full CI and
security checks apply in both cases. No source changes or tests establish live
authentication, notification, publication, service supervision or activation
acceptance until actual runtime evidence is retained.
