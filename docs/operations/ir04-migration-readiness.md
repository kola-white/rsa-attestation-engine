# IR-04 — migration execution procedure for separate authorization

This is preparation, not authorization to cut over. PostgreSQL 16 only. The managed
Nov29 rehearsal databases are non-authoritative and must never be treated as current.
Reuse IR-02/03 ownership mapping, verified CA/Keychain helper and catalog/data checks.

## Preconditions and operator checkpoint

Obtain an approved maintenance window, operator coverage and separate cutover
permission. Confirm provider backup/PITR availability, an acceptable current recovery
point and recovery demonstration/policy disposition. Confirm source and target
headroom, all runtime caps and protected baseline, independent encrypted backup
receipt, signer recovery prerequisites and ability to restore service within four
hours. No additional paid restore resource is implied. Abort if any mandatory
checkpoint is unresolved. Private target access must remain restricted to the
existing Droplet; use the private hostname, CA and `sslmode=verify-full`.

Secure reusable access lives under the already-validated credential helper. No
passwords in argv, history, chat, files in Git or diagnostic output. Do not use
`doadmin` for runtime. Preserve `cvera_data_owner`, `evt-app`, scoped migration and
runtime roles; map **all** default ACL grantors/grantees referring to `postgres`
explicitly. SECURITY DEFINER ownership/search paths, ACLs and immutable triggers
must match the accepted IR-03 mapping, not merely restore without errors.

## Guarded execution sequence

The commands describe exact existing service names; run them only under subsequent
migration authorization. Record UTC boundaries and exit codes privately. A failed
step leaves writes closed pending reconciliation; do not automatically reopen both
systems.

1. Save the current release SHA, container images, protected `.env` and identity
   configuration in the private rollback directory. Retain original databases and
   independent encrypted recovery material. Stop all application writers while
   leaving source PostgreSQL running:

   ```sh
   cd /opt/cvera/rsa-attestation-engine/apps/evt-api-go
   docker compose stop api kratos kratos-courier
   ```

   Ensure no other writer exists. Read-only `pg_stat_activity` must show no runtime
   or migration transaction. Stop/reconcile unexpected writers; never indiscriminately
   terminate sessions. Keep maintenance/access controls closed until final acceptance.

2. Capture fresh protected fingerprints and table/catalog/sequence inventories.
   Create a **new** cluster-wide encrypted checkpoint through the installed backup
   helper while all writers remain stopped; verify protected Mac receipt and hashes.
   The checkpoint includes both databases at a shared physical recovery point.
   Do not reuse the rehearsal snapshot or use independent live dumps as evidence of
   cross-database consistency.

3. Restore that checkpoint in the existing isolated bounded PostgreSQL 16 recovery
   environment, verify `pg_verifybackup`, WAL and historical fingerprints. Export
   both logical databases from this frozen recovered cluster using native PG16
   `pg_dump -Fc`; prepare role/default-ACL mapping using the accepted IR-03 procedure.
   Physical cluster files cannot be restored into DigitalOcean managed PostgreSQL.
   Use encrypted transfer/restricted scratch space; no raw records in evidence.

4. Preserve a recovery baseline of the managed rehearsal target before replacing
   its contents. Under the separately authorized destructive-import checkpoint,
   remove only the two rehearsal logical databases, recreate accepted ownership,
   import logical archives through the verified private TLS credential helper and
   apply the exact reviewed ACL/grantor mapping. Never reset the cluster or unrelated
   provider databases. No application points at the target yet.

5. Run existing IR-03 reconciliation/security checks against the **fresh selected
   source snapshot**: all 55 table counts/digests, sequences, constraints/functions,
   46 SECURITY DEFINER routines, 22 immutable/protection triggers, extensions,
   ownership/default ACLs, identity relationships and protected fingerprints.
   Preserve known test-marked references without unrelated repair. Reject TLS with
   wrong CA/hostname and reject unauthorized roles. Verify no copied rehearsal
   fixture remains. Reconcile actual counts if a separately approved schema change
   has occurred; do not force historical totals.

6. Prepare protected source-host configuration pointing runtime roles to private
   target `evt`/`evt_kratos` with verified TLS and the 4+4+6+4 pool caps. Keep the
   original instance inaccessible to runtime writers during target activation.
   Enforce single-writer operation before restarting the three services. Restrict
   any isolated validation SMTP/notifications; do not activate genuine issuance,
   status publication or trust projections. Confirm health, normal authentication,
   authorization denial, session/identity continuity and Courier behavior through
   an approved controlled test context. No arbitrary writes to protected history.

7. Reconcile again and document the exact first target-write time. Open service
   only after explicit validation acceptance. Monitor pool occupancy, waiting/error
   rates, disk, readiness, authorization and recovery-point lag. Confirm actual
   managed backup/PITR coverage and independently protected off-host recovery.
   Do not retire source databases, images, secrets or the original Droplet.

## Rollback boundaries

**Before target writes:** keep writers stopped; prove the source is still the frozen
accepted baseline, restore protected prior source DSNs/images, validate source health
and fingerprints, then reopen only the source. A connection-string revert alone is
not sufficient if target writes may have occurred.

**After any target writes:** close access and stop all target writers; preserve fresh
encrypted snapshots of both systems and a write-boundary audit. Reconcile target
changes (including Kratos sessions/identities, Courier queue and immutable record
relationships) into an approved reverse transfer or choose forward repair. No blind
DSN reversal, source overwrite, duplicate issuance or dual writers. If safe reverse
reconciliation cannot be established, remain closed and escalate. Recovery objectives
must account for this boundary; a quick database restore is not full-service RTO.

The source recurring physical-backup timer must not silently follow a DSN change.
At cutover, explicitly hand off monitoring to target provider PITR and a reviewed
logical off-host backup process; retain source checkpoints. Target recurring logical
backup implementation/activation belongs to migration authorization, not this source
pool rollout. Local synthetic MCP replay/consent/version files are separate from DB
backups; inventory any activated production state and its recovery coverage before
Stage4F. No production remote MCP state is introduced here.

## Readiness outcome

Pool-control deployment and tested source recovery controls remove specific
infrastructure gaps. Managed backup availability, demonstrated recovery coverage,
full-service recovery/key recovery and explicit cutover acceptance remain distinct.
The plan is ready for owner review; it does not assert that a production migration
has run, that RPO/RTO are achieved, or that Stage4F is authorized.
