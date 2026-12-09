package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	evtdb "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/db"
	ec "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evidencecredential"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evt"
)

type lifecycleSigner struct {
	ec.Signer
	calls         atomic.Int32
	fail, corrupt bool
}

func (s *lifecycleSigner) SignEvidenceClaims(ctx context.Context, claims ec.Claims) (string, error) {
	s.calls.Add(1)
	if s.fail {
		return "", errors.New("synthetic signing failure")
	}
	if s.corrupt {
		claims.Employment.Title = "substituted synthetic role"
	}
	return s.Signer.SignEvidenceClaims(ctx, claims)
}

func lifecycleSetup(t *testing.T, originalBeforeMigration bool, shortOriginal ...bool) (issuedFixture, *evtdb.IssuanceEngine, evtdb.IssuanceResult) {
	t.Helper()
	x, _ := publicationSetup(t)
	grantScopedIssuer(t, x, x.f.other, "1 hour")
	bindPortableHolder(t, x)
	evidenceExec(t, x.f.pool, employerSQL(t, "../../migrations/000027_portable_authority_selection.sql"))
	issue := func() evtdb.IssuanceResult {
		current := x.engine.Signer
		if len(shortOriginal) > 0 && shortOriginal[0] {
			key, err := rsa.GenerateKey(rand.Reader, 3072)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "lifecycle-prior.pem")
			if err = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0600); err != nil {
				t.Fatal(err)
			}
			prior, err := evt.NewAttestationSignerFromPEMPath(path)
			if err != nil {
				t.Fatal(err)
			}
			public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			evidenceExec(t, x.f.pool, `INSERT INTO evidence_issuer_credentials(issuer_id,kid,public_key_pem,spki_sha256,valid_from,valid_until,claim_lifetime_seconds,established_by,authority_basis_ref) VALUES('https://cvera.app',$1,$2,$3,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '6 seconds',5,'synthetic-only-owner','synthetic-only-expiring-key')`, prior.KeyID(), string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public})), ec.Fingerprint(&key.PublicKey))
			x.engine.Signer = prior
		}
		result, err := x.engine.Issue(context.Background(), x.f.other, x.request, "binding-employer")
		x.engine.Signer = current
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	var original evtdb.IssuanceResult
	if originalBeforeMigration {
		original = issue()
	}
	// Hostile defaults apply to every new relation/routine in the migration.
	role := pgx.Identifier{x.f.runtime}.Sanitize()
	var schema string
	if err := x.f.pool.QueryRow(context.Background(), `SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	evidenceExec(t, x.f.pool, `ALTER DEFAULT PRIVILEGES IN SCHEMA `+pgx.Identifier{schema}.Sanitize()+` GRANT EXECUTE ON FUNCTIONS TO `+role)
	evidenceExec(t, x.f.pool, `ALTER DEFAULT PRIVILEGES IN SCHEMA `+pgx.Identifier{schema}.Sanitize()+` GRANT ALL ON TABLES TO `+role)
	evidenceExec(t, x.f.pool, employerSQL(t, "../../migrations/000028_portable_lifecycle.sql"))
	if !originalBeforeMigration {
		original = issue()
	}
	return x, &evtdb.IssuanceEngine{DB: &evtdb.DB{Pool: x.f.pool}, Signer: x.engine.Signer, RequirePortable: true}, original
}

func lifecycleGrant(t *testing.T, x issuedFixture, parent, action string) evtdb.LifecycleOperation {
	t.Helper()
	op := evtdb.LifecycleOperation{ID: uuid.NewString(), GrantID: uuid.NewString(), ParentID: parent, Action: action, Actor: "synthetic-lifecycle-operator"}
	evidenceExec(t, x.f.pool, `INSERT INTO portable_lifecycle_grants(grant_id,operation_id,parent_id,action,actor,authorization_id,claim_digest,manifest_digest,technical_mandate_ref,holder_consent_ref,established_by,valid_from,valid_until)
 SELECT $1,$2,$3,$4,$5,$6,r.signed_claims->'evidence_binding'->>'snapshot_sha256',r.signed_claims->'evidence_binding'->>'manifest_sha256','synthetic-only-technical-mandate','synthetic-only-holder-consent','synthetic-owner',clock_timestamp()-interval '1 second',clock_timestamp()+interval '1 hour'
 FROM portable_credential_registry c JOIN evidence_issued_credentials r ON r.credential_id=c.root_id WHERE c.credential_id=$3`, op.GrantID, op.ID, parent, action, op.Actor, x.authorityID)
	return op
}

func lifecycleApply(t *testing.T, e *evtdb.IssuanceEngine, op evtdb.LifecycleOperation) evtdb.IssuanceResult {
	t.Helper()
	r, err := e.ApplyLifecycle(context.Background(), op)
	if err != nil || r.Credential == "" {
		t.Fatal("lifecycle operation failed", err)
	}
	return r
}

func lifecycleFacts(t *testing.T, x issuedFixture, raw string) ec.Facts {
	t.Helper()
	var facts ec.Facts
	if err := x.engine.WithFacts(context.Background(), ec.Digest([]byte(raw)), func(f ec.Facts) error { facts = f; return nil }); err != nil {
		t.Fatal("trusted resolution failed", err)
	}
	return facts
}

func lifecycleCounts(t *testing.T, x issuedFixture, want int) {
	t.Helper()
	var count, assigned, originals int
	if err := x.f.pool.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM portable_lifecycle_receipts),(SELECT count(*) FROM portable_status_allocations),(SELECT count(*) FROM evidence_issued_credentials)`).Scan(&count, &assigned, &originals); err != nil || count != want || assigned != want+1 || originals != 1 {
		t.Fatal("non-atomic or duplicate persistence", count, assigned, originals, err)
	}
}

func TestPortableLifecycleExpiredParentAndRotatedKey(t *testing.T) {
	x, engine, original := lifecycleSetup(t, true, true)
	prior := lifecycleFacts(t, x, original.Credential)
	if prior.Key.KID == engine.Signer.KeyID() {
		t.Fatal("fixture did not rotate signing key")
	}
	for {
		var now time.Time
		if err := x.f.pool.QueryRow(context.Background(), `SELECT clock_timestamp()`).Scan(&now); err != nil {
			t.Fatal(err)
		}
		if !now.Before(prior.Key.ValidUntil) && !now.Before(prior.Claims.ExpiresAt.Time) {
			break
		}
		time.Sleep(prior.Key.ValidUntil.Sub(now) + time.Millisecond)
	}
	// Current expiry is not mathematical signature failure. The original exact
	// bytes remain verifiable under the retained prior public key.
	var originalClaims ec.Claims
	if token, err := jwt.ParseWithClaims(original.Credential[:len(original.Credential)-1], &originalClaims, func(*jwt.Token) (any, error) { return prior.Key.PublicKey, nil }, jwt.WithValidMethods([]string{"RS256"}), jwt.WithoutClaimsValidation()); err != nil || !token.Valid {
		t.Fatal("expired original signature lost", err)
	}
	child := lifecycleApply(t, engine, lifecycleGrant(t, x, original.CredentialID, "RENEW"))
	facts := lifecycleFacts(t, x, child.Credential)
	if facts.Key.KID != engine.Signer.KeyID() || facts.Claims.CredentialFingerprint == prior.Claims.CredentialFingerprint || !facts.Claims.ExpiresAt.After(prior.Claims.ExpiresAt.Time) || facts.Claims.Lifecycle.OriginalAdjudicatedAt != prior.OriginalAdjudicatedAt.Unix() {
		t.Fatal("renewal did not use current key and actual original review")
	}
	lifecycleCounts(t, x, 1)
}

func TestPortableLifecyclePersistence(t *testing.T) {
	for _, backfill := range []bool{true, false} {
		name := "future-original"
		if backfill {
			name = "existing-original"
		}
		t.Run(name, func(t *testing.T) {
			x, engine, original := lifecycleSetup(t, backfill)
			ctx := context.Background()
			var protectedBefore, protectedAfter string
			fingerprint := `SELECT encode(sha256(convert_to(jsonb_build_object('receipt',(SELECT to_jsonb(i) FROM evidence_issued_credentials i),'request',(SELECT to_jsonb(r) FROM evt_requests r WHERE request_id=$1))::text,'UTF8')),'hex')`
			if err := x.f.pool.QueryRow(ctx, fingerprint, x.request).Scan(&protectedBefore); err != nil {
				t.Fatal(err)
			}
			op := lifecycleGrant(t, x, original.CredentialID, "RENEW")
			signer := &lifecycleSigner{Signer: engine.Signer}
			engine.Signer = signer
			child := lifecycleApply(t, engine, op)
			facts := lifecycleFacts(t, x, child.Credential)
			if !facts.BindingValid || !facts.KnownStatus || facts.ClaimRevoked || facts.Claims.Lifecycle == nil || facts.Claims.Lifecycle.RootID != original.CredentialID || facts.Claims.Lifecycle.ParentSHA256 != ec.Digest([]byte(original.Credential)) || facts.Claims.Lifecycle.OriginalAdjudicatedAt != facts.OriginalAdjudicatedAt.Unix() {
				t.Fatal("lineage/evidence/time/status not preserved")
			}
			// Simulate the caller losing its success reply: same complete identity
			// returns exact committed bytes, even after its technical grant ends.
			evidenceExec(t, x.f.pool, `UPDATE portable_lifecycle_grants SET revoked_at=clock_timestamp(),revoked_by='synthetic-owner',revocation_reason='operation completed' WHERE grant_id=$1`, op.GrantID)
			replay := lifecycleApply(t, engine, op)
			if replay != child || signer.calls.Load() != 1 {
				t.Fatal("retry signed again or replaced committed bytes")
			}
			got, found, err := engine.ReconcileLifecycle(ctx, op)
			if err != nil || !found || got != child {
				t.Fatal("exact reconciliation failed", err)
			}
			changed := op
			changed.Actor = "unrelated-operator"
			if _, _, err = engine.ReconcileLifecycle(ctx, changed); err == nil {
				t.Fatal("operation identity was mutable")
			}
			if err = x.f.pool.QueryRow(ctx, fingerprint, x.request).Scan(&protectedAfter); err != nil || protectedBefore != protectedAfter {
				t.Fatal("primary receipt/request changed", err)
			}
			lifecycleCounts(t, x, 1)
			successor := lifecycleApply(t, engine, lifecycleGrant(t, x, child.CredentialID, "SUPERSEDE"))
			parentFacts := lifecycleFacts(t, x, child.Credential)
			successorFacts := lifecycleFacts(t, x, successor.Credential)
			rootFacts := lifecycleFacts(t, x, original.Credential)
			if !parentFacts.KnownStatus || !parentFacts.ClaimRevoked || successorFacts.ClaimRevoked || !successorFacts.BindingValid || !successorFacts.KnownStatus || rootFacts.ClaimRevoked {
				t.Fatal("supersession affected root/successor or missed predecessor")
			}
			if err = x.f.pool.QueryRow(ctx, fingerprint, x.request).Scan(&protectedAfter); err != nil || protectedBefore != protectedAfter {
				t.Fatal("supersession replaced primary receipt", err)
			}
			lifecycleCounts(t, x, 2)
			// Source reconciliation includes every lifecycle slot before publication.
			tx, err := x.f.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			var source []byte
			if err = tx.QueryRow(ctx, `SELECT portable_publication_source()`).Scan(&source); err != nil {
				t.Fatal("publisher excluded lifecycle", err)
			}
			var packet struct {
				Slots []struct {
					Index   int64
					Revoked bool
				}
			}
			if json.Unmarshal(source, &packet) != nil || len(packet.Slots) != 3 {
				t.Fatal("incomplete published cohort")
			}
			if err = tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			// Root withdrawal disqualifies every derived artifact without replacing
			// its original signed artifact or pretending a new review took place.
			evidenceExec(t, x.f.pool, `SELECT revoke_bound_credential($1,'synthetic-owner','dedicated root withdrawal')`, original.CredentialID)
			for _, raw := range []string{original.Credential, child.Credential, successor.Credential} {
				f := lifecycleFacts(t, x, raw)
				if !f.KnownStatus || !f.ClaimRevoked {
					t.Fatal("root withdrawal missed lineage")
				}
			}
			var unrevoked int
			if err = x.f.pool.QueryRow(ctx, `SELECT count(*) FROM portable_status_allocations WHERE state=0`).Scan(&unrevoked); err != nil || unrevoked != 0 {
				t.Fatal("offline revocation projection missed lineage", err)
			}
			if got, found, err = engine.ReconcileLifecycle(ctx, op); err != nil || !found || got != child {
				t.Fatal("revocation erased original operation result", err)
			}
		})
	}
}

func TestPortableLifecycleConcurrentOperations(t *testing.T) {
	for _, same := range []bool{true, false} {
		name := "competing-operations"
		if same {
			name = "same-operation"
		}
		t.Run(name, func(t *testing.T) {
			x, engine, original := lifecycleSetup(t, true)
			signer := &lifecycleSigner{Signer: engine.Signer}
			engine.Signer = signer
			first := lifecycleGrant(t, x, original.CredentialID, "RENEW")
			ops := []evtdb.LifecycleOperation{first, first, first, first}
			if !same {
				for i := 1; i < len(ops); i++ {
					ops[i] = lifecycleGrant(t, x, original.CredentialID, "RENEW")
				}
			}
			var wg sync.WaitGroup
			var accepted atomic.Int32
			results := make(chan string, len(ops))
			for _, op := range ops {
				wg.Add(1)
				go func(op evtdb.LifecycleOperation) {
					defer wg.Done()
					r, err := engine.ApplyLifecycle(context.Background(), op)
					if err == nil {
						accepted.Add(1)
						results <- r.CredentialID
					}
				}(op)
			}
			wg.Wait()
			close(results)
			want := int32(1)
			if same {
				want = 4
			}
			if accepted.Load() != want || signer.calls.Load() != 1 {
				t.Fatal("concurrent duplicate/fork", accepted.Load(), signer.calls.Load())
			}
			ids := map[string]bool{}
			for id := range results {
				ids[id] = true
			}
			if len(ids) != 1 {
				t.Fatal("operation result forked")
			}
			lifecycleCounts(t, x, 1)
		})
	}
}

func TestPortableLifecycleDenials(t *testing.T) {
	for _, name := range []string{"expired-grant", "revoked-grant", "wrong-actor", "wrong-action", "wrong-parent", "selected-authority-missing", "claim-changed", "scan-infected", "root-key-revoked", "parent-revoked", "missing-status", "signing-failed", "signer-output-changed", "supersede-primary", "status-counter-rollback"} {
		t.Run(name, func(t *testing.T) {
			x, engine, original := lifecycleSetup(t, true)
			op := lifecycleGrant(t, x, original.CredentialID, "RENEW")
			signer := &lifecycleSigner{Signer: engine.Signer}
			engine.Signer = signer
			switch name {
			case "expired-grant":
				// Advance only the local fixture clock inputs through a new grant.
				op.ID, op.GrantID = uuid.NewString(), uuid.NewString()
				evidenceExec(t, x.f.pool, `INSERT INTO portable_lifecycle_grants SELECT $1,$2,parent_id,action,actor,authorization_id,claim_digest,manifest_digest,technical_mandate_ref,holder_consent_ref,established_by,established_at,clock_timestamp()-interval '2 hours',clock_timestamp()-interval '1 hour',NULL,NULL,NULL FROM portable_lifecycle_grants LIMIT 1`, op.GrantID, op.ID)
			case "revoked-grant":
				evidenceExec(t, x.f.pool, `UPDATE portable_lifecycle_grants SET revoked_at=clock_timestamp(),revoked_by='synthetic-owner',revocation_reason='withdrawn'`)
			case "wrong-actor":
				op.Actor = "other-synthetic-operator"
			case "wrong-action":
				op.Action = "SUPERSEDE"
			case "wrong-parent":
				op.ParentID = uuid.NewString()
			case "selected-authority-missing":
				id := uuid.NewString()
				evidenceExec(t, x.f.pool, `INSERT INTO portable_publication_configs SELECT $1,'missing-selected-authorization',employer_id,issuer_id,root_kid,trust_uri,status_uri,approved_by,basis_ref,approved_at FROM portable_publication_configs`, id)
				evidenceExec(t, x.f.pool, `UPDATE portable_publication_control SET config_id=$1,changed_at=clock_timestamp()`, id)
			case "claim-changed":
				evidenceExec(t, x.f.pool, `UPDATE evt_requests SET claim_snapshot='{}' WHERE request_id=$1`, x.request)
			case "scan-infected":
				evidenceExec(t, x.f.pool, `UPDATE evidence_scan_jobs SET scan_status='INFECTED'`)
			case "root-key-revoked":
				evidenceExec(t, x.f.pool, `UPDATE evidence_issuer_credentials SET revoked_at=clock_timestamp(),revoked_by='synthetic-owner',revocation_reason='withdrawn'`)
			case "parent-revoked":
				evidenceExec(t, x.f.pool, `SELECT revoke_bound_credential($1,'synthetic-owner','withdrawn')`, original.CredentialID)
			case "missing-status": // Fault injection: remove one allocation in this disposable schema only.
				evidenceExec(t, x.f.pool, `ALTER TABLE portable_status_allocations DISABLE TRIGGER portable_immutable`)
				evidenceExec(t, x.f.pool, `DELETE FROM portable_status_allocations`)
				evidenceExec(t, x.f.pool, `ALTER TABLE portable_status_allocations ENABLE TRIGGER portable_immutable`)
			case "signing-failed":
				signer.fail = true
			case "signer-output-changed":
				signer.corrupt = true
			case "supersede-primary":
				op = lifecycleGrant(t, x, original.CredentialID, "SUPERSEDE")
			case "status-counter-rollback":
				evidenceExec(t, x.f.pool, `SELECT setval('portable_status_index',0,false)`)
			}
			r, err := engine.ApplyLifecycle(context.Background(), op)
			if err == nil || r.Credential != "" {
				t.Fatal("unsafe lifecycle accepted")
			}
			var count int
			if err = x.f.pool.QueryRow(context.Background(), `SELECT count(*) FROM portable_lifecycle_receipts`).Scan(&count); err != nil || count != 0 {
				t.Fatal("failed operation persisted", err)
			}
			if name == "signing-failed" || name == "signer-output-changed" {
				if signer.calls.Load() != 1 {
					t.Fatal("signer fixture not exercised")
				}
			}
		})
	}
}

func TestPortableLifecycleRollbackAndAccess(t *testing.T) {
	x, engine, original := lifecycleSetup(t, true)
	op := lifecycleGrant(t, x, original.CredentialID, "RENEW")
	ctx := context.Background()
	for _, query := range []string{`SELECT * FROM portable_credential_registry`, `SELECT * FROM portable_lifecycle_receipts`, `SELECT * FROM portable_lifecycle_grants`, `SELECT reconcile_portable_lifecycle(NULL,NULL,NULL,NULL,NULL)`, `SELECT prepare_portable_lifecycle(NULL,NULL,NULL,NULL,NULL,NULL)`, `SELECT commit_portable_lifecycle(NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL)`, `SELECT portable_lifecycle_context(NULL,NULL,NULL,NULL,NULL,NULL)`, `SELECT resolve_bound_credential_before_lifecycle(NULL)`, `SELECT register_original_portable_credential()`} {
		_, err := x.engine.DB.Pool.Exec(ctx, query)
		if state, ok := err.(interface{ SQLState() string }); !ok || state.SQLState() != "42501" {
			t.Fatal("runtime gained lifecycle capability", err)
		}
	}
	for _, query := range []string{`DELETE FROM portable_credential_registry`, `UPDATE portable_credential_registry SET token_sha256=repeat('a',64)`, `DELETE FROM portable_lifecycle_grants`, `UPDATE portable_lifecycle_grants SET actor='other-actor'`} {
		if _, err := x.f.pool.Exec(ctx, query); err == nil {
			t.Fatal("immutable lifecycle source changed")
		}
	}
	unknown := op
	unknown.ID = uuid.NewString()
	if _, found, err := engine.ReconcileLifecycle(ctx, unknown); err != nil || found {
		t.Fatal("uncommitted operation falsely reconciled", err)
	}
	tx, err := x.f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var prepared []byte
	if err = tx.QueryRow(ctx, `SELECT prepare_portable_lifecycle($1,$2,$3,$4,$5,$6)`, op.ID, op.GrantID, op.ParentID, op.Action, op.Actor, engine.Signer.KeyID()).Scan(&prepared); err != nil {
		t.Fatal(err)
	}
	var p struct{ Status ec.CredentialStatus }
	if json.Unmarshal(prepared, &p) != nil {
		t.Fatal("preparation decode")
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	child := lifecycleApply(t, engine, op)
	if lifecycleFacts(t, x, child.Credential).Claims.Status.List.Index <= p.Status.List.Index {
		t.Fatal("aborted index reused")
	}
	lifecycleCounts(t, x, 1)
	// Root/child resolver source ownership is checked on every trusted lookup.
	evidenceExec(t, x.f.pool, `ALTER TABLE portable_lifecycle_receipts ENABLE ROW LEVEL SECURITY`)
	if err = x.engine.WithFacts(ctx, ec.Digest([]byte(child.Credential)), func(ec.Facts) error { t.Error("unsafe source delivered facts"); return nil }); err == nil {
		t.Fatal("unsafe lifecycle table trusted")
	}
}

func TestPortableLifecycleSupersessionRollback(t *testing.T) {
	x, engine, original := lifecycleSetup(t, true)
	child := lifecycleApply(t, engine, lifecycleGrant(t, x, original.CredentialID, "RENEW"))
	op := lifecycleGrant(t, x, child.CredentialID, "SUPERSEDE")
	// Fail at the last supersession write, after successor and allocation inserts.
	evidenceExec(t, x.f.pool, `CREATE FUNCTION fail_local_supersession() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'synthetic final-write failure'; END$$`)
	evidenceExec(t, x.f.pool, `CREATE TRIGGER fail_local_supersession BEFORE UPDATE ON portable_lifecycle_receipts FOR EACH ROW EXECUTE FUNCTION fail_local_supersession()`)
	if r, err := engine.ApplyLifecycle(context.Background(), op); err == nil || r.Credential != "" {
		t.Fatal("failed supersession released artifact")
	}
	lifecycleCounts(t, x, 1)
	if f := lifecycleFacts(t, x, child.Credential); f.ClaimRevoked || !f.KnownStatus {
		t.Fatal("failed supersession revoked predecessor")
	}
	evidenceExec(t, x.f.pool, `DROP TRIGGER fail_local_supersession ON portable_lifecycle_receipts`)
	successor := lifecycleApply(t, engine, op)
	lifecycleCounts(t, x, 2)
	// A revoked parent cannot produce a fork; revoked descendants cannot be reset.
	if r, err := engine.ApplyLifecycle(context.Background(), lifecycleGrant(t, x, child.CredentialID, "RENEW")); err == nil || r.Credential != "" {
		t.Fatal("superseded parent renewed")
	}
	if _, err := x.f.pool.Exec(context.Background(), `UPDATE portable_lifecycle_receipts SET revoked_at=NULL,revoked_by=NULL,revocation_reason=NULL WHERE credential_id=$1`, child.CredentialID); err == nil {
		t.Fatal("reinstatement accepted")
	}
	// A further explicit withdrawal of a derived lineage reaches its successor,
	// while leaving the original primary attestation in force.
	evidenceExec(t, x.f.pool, `SELECT revoke_bound_credential($1,'synthetic-owner','derived lineage withdrawn')`, child.CredentialID)
	if !lifecycleFacts(t, x, successor.Credential).ClaimRevoked || lifecycleFacts(t, x, original.Credential).ClaimRevoked {
		t.Fatal("derived withdrawal crossed or missed lineage")
	}
}

func TestPortableLifecycleIncompleteChildStatus(t *testing.T) {
	x, engine, original := lifecycleSetup(t, true)
	child := lifecycleApply(t, engine, lifecycleGrant(t, x, original.CredentialID, "RENEW"))
	// Inject loss only in the disposable schema. Absence must become UNKNOWN in
	// trusted resolution and unavailable in publication, never a GOOD status bit.
	evidenceExec(t, x.f.pool, `ALTER TABLE portable_status_allocations DISABLE TRIGGER portable_immutable`)
	evidenceExec(t, x.f.pool, `DELETE FROM portable_status_allocations WHERE credential_id=$1`, child.CredentialID)
	evidenceExec(t, x.f.pool, `ALTER TABLE portable_status_allocations ENABLE TRIGGER portable_immutable`)
	if facts := lifecycleFacts(t, x, child.Credential); facts.KnownStatus {
		t.Fatal("missing derived status became known/good")
	}
	if _, err := engine.DB.PreparePublication(context.Background(), x.engine.Signer.(*evt.AttestationSigner)); err == nil {
		t.Fatal("publisher accepted incomplete derived status source")
	}
}
