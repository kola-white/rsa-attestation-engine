# Governed signing-key and pinned-anchor continuity

This is the bounded continuation of existing key/publication operations. It adds
no listener, schema, database role, subscription or automatic issuer authority.
No lifecycle issuance or consent is part of the transition.

Register the prepared successor public key through the existing reviewed
registration transaction, retaining the established finite key window and claim
lifetime. Existing issuer eligibility selects an explicit key ID: registering
the successor does not revoke the predecessor or select a publication root.
Keep the old public key, validity, credentials, status history and artifacts.

Before switching the publication root, drain the supervised publisher and
reconcile its original pending intent. Retain the exact last authenticated
predecessor trust/status pair, native bounded anchor and public version pointer.
Install a protected canonical `cvera.publication-predecessor.v1` document binding
that exact pair to the intended successor anchor. `PORTABLE_PUBLICATION_PREDECESSOR`
selects only this operator-installed file; credentials, origins and client calls
cannot choose a root. The normal distribution path still has no root fallback.

Use the existing same-scope governed publication configuration transition and
the prepared successor signer. The existing lease, outbox and origin CAS remain
the transaction boundary. Version/time floors, status cohort/issuer and all
known irreversible bits must advance. A partially updated alias pair is accepted
only when each alias is the exact protected predecessor or exact pending
successor. A different artifact or another root is rejected. Keep the original
pending publication on uncertainty; do not sign another intent to bypass it.

## Installed verifier transition while held

An interrupted handoff authenticates the exact final predecessor pair as
historical continuity evidence. Its signature, issuance window, installed
version/time floors and irreversible revocations remain mandatory. It cannot
establish current reliance. The independently installed successor pair must
pass the unchanged current freshness and validity checks. No old-root
republication or timestamp refresh is required after an interruption.

The Mac broker reports only fixed failure phases and an optional public numeric
Keychain OSStatus. It never reports item data, raw errors, remote diagnostics or
credentials. An expired broker window remains denied; a resumed owner action
requires a newly recorded finite window for the same uncommitted operation.

The owner container keeps all capabilities dropped. UID 0 in that container
cannot read the publisher receiver's UID 65532 private directory. Before an
execute invocation, the root host dispatcher copies only the exact bounded
recovery metadata into `mcp03-owner-control/recovery/OPERATION`, outside the
operation's writable bind, and mounts that copy read-only. Both container mount
aliases are read-only. Source owner/modes, symlinks, review markers and JSON
ambiguity are checked; missing inputs abort before the container starts, with
no earlier-copy fallback. Original bytes and timestamps are preserved. The
native guard still decides current health and the full 120-second budget within
the unchanged 300/900-second limits. The receiver, backup artifacts and actual
review markers are not modified. Read-only reconciliation needs no recovery
copy and remains available during a recovery exception.

The existing initial namespace is never initialized again. Prepare the next
protected configuration with the successor anchor and optional already-prepared
dedicated broker renewal. Preserve epoch, generation, data/OAuth/reference keys,
endpoints, policy and operating limits. Raise both explicit profile version
floors beyond the last predecessor publication, no higher than the authenticated
successor pair. This carries cross-root rollback protection into the existing
holder profile too; no new holder engine or state reset is required.

`mcp03-control execute-anchor-transition` captures the entire existing encrypted
namespace, durably writes a 15-minute exact operation intent, authenticates the
retained predecessor checkpoint plus current predecessor/successor publications,
and applies the owner transaction. It retains the predecessor ciphertext as
inactive history and adds one active successor checkpoint. Other records,
receipts, expiries, epoch and original installation reference remain unchanged.
It commits with connectivity and genuine readiness disabled. Quotas still apply.
Recovery authenticates and retains inactive predecessor records, using only the
single active configured profile as its current checkpoint.

`reconcile-anchor-transition` cannot initialize or apply a missing operation. It
checks the original intent/namespace and exact committed successor snapshot,
including operation ID, expiry and unchanged predecessor ciphertext. Historical
signature inspection during reconciliation is not current reliance or activation.

## Existing credential custody pattern

`operations/MCP03OwnerBroker.swift` follows the accepted lifecycle broker pattern
without changing the credential helper or its PostgreSQL client allowlist. The
Mac OS must authorize this distinct signed application's access to the existing
migration Keychain item. Choose Allow once. No credential is requested in chat.
The broker pins its own binary and SSH host file and accepts only one installed
canonical operation UUID, `execute|reconcile`, within its finite transport window.

The fixed root-private `mcp03-owner-dispatch.py` checks its exact operation packet,
one-hour maximum transport window, binary hash and configuration names. It invokes
only the corresponding transition command. The existing password is forwarded
directly through authenticated SSH and container stdin, never argv, environment,
logs or a retained password file. The connection metadata reuses the existing
private database, migration role and verify-full CA configuration. This does not
create a new broad login: the credential remains the existing owner principal,
narrowed by the fixed authenticated invocation boundary.

The native command runs for at most 120 seconds in a root-operated, no-capability,
read-only container with 64MiB memory, 0.25 CPU, 64 PIDs and core dumps/logging
disabled. Only its operation directory is writable. It reads the existing
private recovery observation and rejects stale, missing, malformed, future or
review-required health across the unchanged 300/900-second limits and full job
budget. Memory/disk reserve floors are retained. Reconciliation and other
read-only preparation do not falsely establish production mutation readiness.

## Finish and evidence

Shared-code releases still receive full required API validation and deployment.
For this constrained host, the existing CI/SSH path transfers the exact image
already built and scanned by CI, with source/image/archive hashes, rather than
compiling it again on production. The existing deployment command accepts the
protected artifact directory as its optional second argument, validates the
integrated SHA and archive, checks native recovery/reserve signals before load
and restart, and retains the existing health/version checks. No registry or
infrastructure is added. The CI runtime artifact has one-day retention; durable
release provenance and the deployed image remain retained by normal closeout.

Use the existing holder profile installation into a new private filename, with
the raised floors, and retain the existing vault, key, state and installation
marker. Do not run holder-state initialization again. Old public artifacts and
original point-in-time verification remain available; they are not current
credential eligibility assertions.

Complete actual publisher recurrence/freshness, native pin transaction and holder
runtime checks before review-stage activation. Retain source/binary/container
provenance, protected archive, exact intent, predecessor/successor public hashes,
operation outcomes, epoch and record reconciliation. The code and isolated tests
alone are not runtime acceptance. Retire the expired owner transport allowlist
after closeout; retain its evidence and the finite machine credential/key rotation
deadlines in existing monitoring. Mac recovery availability remains a documented
dependency. No private credential, receipt claim or holder secret belongs in the
public reviewer material.

### Private runtime custody

The API remains UID 65532 with private directory mode 0700 and active configuration, request signing key and epoch fence mode 0600. Bind the original configuration **directory** read-only so atomic epoch-fence replacements remain visible; do not bind an individual fence inode or a separate stale copy. Retain predecessor configuration and keys without widening their permissions. Custody changes do not enable connector gates.

The capability-free UID 0 owner controller receives an exact invocation-private snapshot of only the fixed before/after configurations, their locally referenced request keys and current epoch fence. The root dispatcher validates private ownership, regular files, bounded sizes and fixed paths, and rejects inputs changed during collection. Its snapshot lives outside the operation’s writable mount and is bound read-only, then removed after invocation. Original runtime files are never removed or rewritten by this collection. Native intent hashes, authorization expiry, recovery admission and transition checks remain mandatory. No issuer signing key is copied into this snapshot.
