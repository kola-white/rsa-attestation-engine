# MCP-03 state installation and recovery

This procedure concerns the connector namespace introduced by migration 29. It
does not repeat Stage 4F recovery acceptance, restore a database, enable issuance,
change an adjudication, or activate genuine external clients. The tool has no
activation command. Production installation and recovery have not been performed.

## Boundaries

- Run `/mcp03-control` explicitly as the existing database owner operator, using
  `MCP03_OWNER_DB_URL` from the existing approved secret channel. The URI must use
  the private provider hostname, `sslmode=verify-full` and the existing CA file.
  Never put that URI, key material or a credential in command arguments or logs.
- The API runtime cannot assume `cvera_data_owner`. The tool has no listener,
  does not create credentials and is not invoked at API startup.
- Configuration, broker key, intents and the external epoch fence use protected
  files (0600) in existing private directories (0700). Mount the protected
  directory into application processes, read-only, rather than binding one fence
  inode: atomic replacement must become visible to every process.
- The fence must be preserved independently of a database backup/restore. Every
  connector route, readiness check and cleanup worker checks it. An unavailable
  or mismatched fence denies access; it does not fall back to restored readiness.
- Persisted initial-install markers prevent a missing trust record from being
  treated as a new installation. Normal startup never initializes trust/replay
  state. All source migrations remain disabled by default.

## Initial installation

Apply migration 29 once in the established owner transaction after migration 28.
Keep `enabled=false`, `genuine_ready=false`; retain the migration's recovery epoch
in protected configuration and its external fence. Install a distinct request
broker key; never use an issuer/root key or extend accepted validity windows.
Validate the operator profile, existing publisher's signed public material and
the protected-file permissions before proceeding.

1. `mcp03-control prepare-initial --config CONFIG --trust TRUST_JWT --status STATUS_JWT --out INITIAL_INTENT`
2. Retain the exact intent outside the database in protected operational evidence.
3. `mcp03-control install-initial --config CONFIG --intent INITIAL_INTENT`
4. Require `INSTALLED_DISABLED`. On an uncertain result use
   `mcp03-control reconcile-initial --config CONFIG --intent INITIAL_INTENT`.
   `RECONCILED_DISABLED` confirms only the exact committed installation. It
   cannot recreate missing history or replace an existing namespace.

Public material is authenticated through the existing portable trust engine;
neither a private file nor a successful installation grants genuine readiness.
The publisher's stable `trust.jwt` and `status.jwt` aliases are supported; each
artifact still requires independent authentication, freshness and version floors.

## Fenced recovery

Do not start a new restoration exercise for MCP-03. When a real recovery is
otherwise authorized, use the established restoration procedure and retain all
existing backup ciphertext/evidence. Stop all application/connector writers.
Preserve the old configuration and the newest independently retained trusted
high-water checkpoint before database restoration whenever the source is
available. A backup timestamp is not a current trust or PITR freshness proof.

1. `mcp03-control prepare-recovery --config OLD_CONFIG --next-config NEXT_CONFIG --out PLAN`
   prepares new epoch, transaction generation and OAuth secret. Other keys,
   trust anchors, authority/validity windows, policies and recipients stay fixed.
   It creates new files exclusively; preserve partial outputs on failure.
   If only the next configuration was written, use
   `reconcile-recovery-preparation --config OLD_CONFIG --next-config NEXT_CONFIG --out PLAN`
   to reconstruct its exact plan without new secrets or overwritten files.
2. `mcp03-control fence-recovery --config OLD_CONFIG --next-config NEXT_CONFIG --intent PLAN`
   durably replaces the external fence first, then holds the matching database
   namespace disabled. Require `FENCED_NOT_RESTORED`. If the database is unavailable,
   the fence still blocks the old process; rerun this exact command after the
   existing restoration, without starting writers. An unknown epoch is denied.
   While the original source is held and available, retain its public trust
   checkpoint with `checkpoint-held-trust --config OLD_CONFIG --out CHECKPOINT`
   outside the database before restoration. This exports authenticated public
   high-water state only. Preserve prior independent checkpoints if the source
   is lost; do not substitute an empty or newly initialized checkpoint.
3. If restoration reintroduces enabled rows, run the same fence command again to
   hold the restored namespace. Match the protected configuration/key/epoch to
   the actual restored backup. Never guess or reset an unfamiliar epoch.
4. `mcp03-control capture-recovery --config OLD_CONFIG --next-config NEXT_CONFIG --intent PLAN --out ARCHIVE`
   captures the held namespace as authenticated ciphertext plus opaque metadata.
   Retain the archive outside the database before applying changes. No plaintext
   credential, OAuth secret or receipt claims are exported by this command.
5. `mcp03-control prepare-held-recovery --config OLD_CONFIG --next-config NEXT_CONFIG --intent PLAN --archive ARCHIVE --checkpoint CHECKPOINT --trust TRUST_JWT --status STATUS_JWT --out HELD_INTENT`
   merges restored trust observations with the nonempty protected independent
   checkpoint, rejects equivocation/crossed histories, and authenticates fresh
   public material through the existing engine. The checkpoint is trusted
   verifier-owned public state, never holder/client-supplied data. Preserve the
   prepared intent. Missing/mismatched trusted history or unavailable current
   authenticated public material blocks normal recovery. Public storage-lease
   expiry does not erase retained floors or prove signed-material freshness.
6. `mcp03-control apply-held-recovery --config OLD_CONFIG --next-config NEXT_CONFIG --intent PLAN --archive ARCHIVE --held-intent HELD_INTENT`
   compares the complete source namespace to the exact archive in one owner
   transaction, authenticates and re-encrypts every record under the new epoch,
   and invalidates old clients, integrations, grants and outstanding challenges.
   Private receipt contents and expiry dates remain unchanged; no original
   issuer/evidence/claim/reviewer/holder records are modified. Bounded batches
   preserve the existing namespace storage limits. Require `RECOVERED_HELD`.
7. If commit confirmation is ambiguous, use the same arguments with
   `reconcile-held-recovery`. `RECONCILED_HELD` requires the exact new epoch,
   archive, replacement trust snapshot and authenticated recovered ciphertext.
   It cannot apply an uncommitted historical intent or initialize missing state.

Recovery leaves `enabled=false`, `genuine_ready=false` and clears the old readiness
reference. Keep the external fence and next configuration together. Separately
review recovery evidence, current authority/status, original acceptance gates
and all affected grants before any authorized activation. Old connections and
holder authorizations must not be reused. Issuance permissions remain untouched.

## Limits and evidence

The database alone cannot detect an entire rollback under an unchanged epoch.
Neither this tool nor encryption claims otherwise. Mandatory fencing before an
operator restore, independent protected checkpoints and stopped writers address
that failure mode. Restoring both database and external fence to old values, or
silently bypassing this procedure, is outside that guarantee. Lost/ambiguous
checkpoint or key history is a fail-closed recovery review, not fresh startup.

Record UTC time, source/release SHA, hashes of protected intents/configurations,
archive hash, owner operation outcomes, preserved record counts and disabled
readiness evidence. Do not publish the private files or their contents. Local
isolated tests demonstrate namespace re-encryption, receipt preservation, grant
invalidation, epoch fencing, reconciliation and protected-marker preservation;
they are not a production restoration or genuine lifecycle acceptance.
