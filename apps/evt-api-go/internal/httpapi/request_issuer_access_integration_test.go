package httpapi

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

func scopedIssuerSetup(t *testing.T, uris ...string) issuedFixture {
	t.Helper()
	x := issuanceSetup(t)
	portableSetup(t, x, uris...)
	// The deliberately minimal evidence fixture omits this existing production
	// column used by Repo.CandidateSubmit's accepted AUTO dispatch path.
	evidenceExec(t, x.f.pool, `ALTER TABLE evt_requests ADD COLUMN IF NOT EXISTS attestation_dispatched_at timestamptz`)
	evidenceExec(t, x.f.pool, employerSQL(t, "../../migrations/000024_request_scoped_issuer_access.sql"))
	evidenceExec(t, x.f.pool, employerSQL(t, "../../migrations/000025_fresh_portable_issuer_mandate.sql"))
	evidenceExec(t, x.f.pool, `UPDATE employer_hr_assignments SET revoked_at=clock_timestamp(),revoked_by='fixture',revocation_reason='replace broad fixture grant' WHERE principal_id=$1 AND revoked_at IS NULL`, x.f.other)
	return x
}

func TestRequestScopedPortableRefusesLegacyAssignment(t *testing.T) {
	x := issuanceSetup(t)
	portableSetup(t, x)
	evidenceExec(t, x.f.pool, employerSQL(t, "../../migrations/000024_request_scoped_issuer_access.sql"))
	evidenceExec(t, x.f.pool, employerSQL(t, "../../migrations/000025_fresh_portable_issuer_mandate.sql"))
	bindPortableHolder(t, x)
	var legacyAllowed bool
	ctx := context.Background()
	if err := x.engine.DB.Pool.QueryRow(ctx, `SELECT check_employer_hr_assignment($1,'binding-employer')`, x.f.other).Scan(&legacyAllowed); err != nil || !legacyAllowed {
		t.Fatal("fixture must retain its legacy assignment", err)
	}
	if _, err := x.engine.Issue(ctx, x.f.other, x.request, "binding-employer"); err == nil {
		t.Fatal("legacy organization assignment promoted into fresh portable mandate")
	}
	for _, sql := range []string{`SELECT require_scoped_portable_issuer(NULL,NULL,NULL)`, `SELECT prepare_portable_issuance_before_scoped(NULL,NULL,NULL,NULL)`, `SELECT commit_bound_issuance_before_scoped(NULL,NULL,NULL,NULL,NULL,NULL)`} {
		_, err := x.engine.DB.Pool.Exec(ctx, sql)
		if state, ok := err.(interface{ SQLState() string }); !ok || state.SQLState() != "42501" {
			t.Fatal("private helper did not reject runtime at the privilege boundary", err)
		}
	}
	grantScopedIssuer(t, x, x.f.other, "1 hour")
	if _, err := x.engine.Issue(ctx, x.f.other, x.request, "binding-employer"); err != nil {
		t.Fatal("fresh mandate did not authorize unchanged, independently reviewed claim", err)
	}
}

func grantScopedIssuer(t *testing.T, x issuedFixture, principal, duration string) {
	t.Helper()
	evidenceExec(t, x.f.pool, `INSERT INTO request_issuer_grants(grant_id,principal_id,request_id,employer_id,claim_digest,expires_at,granted_by,basis_ref)
 SELECT $1,$2,request_id,employer_id,encode(sha256(convert_to(claim_snapshot::text,'UTF8')),'hex'),clock_timestamp()+$4::interval,'synthetic-operator','synthetic-accepted-mandate'
 FROM evt_requests WHERE request_id=$3`, uuid.NewString(), principal, x.request, duration)
}

func scopedIssuerAllowed(t *testing.T, x issuedFixture, request, employer string) bool {
	t.Helper()
	var allowed bool
	err := x.engine.DB.Pool.QueryRow(context.Background(), `SELECT check_request_issuer_access($1,$2,$3)`, x.f.other, employer, request).Scan(&allowed)
	if err != nil {
		t.Fatal(err)
	}
	return allowed
}

func TestRequestScopedIssuerAccess(t *testing.T) {
	x := scopedIssuerSetup(t)
	if scopedIssuerAllowed(t, x, x.request, "binding-employer") {
		t.Fatal("migration created an issuer grant")
	}
	grantScopedIssuer(t, x, x.f.other, "1 hour")
	if !scopedIssuerAllowed(t, x, x.request, "binding-employer") || scopedIssuerAllowed(t, x, uuid.NewString(), "binding-employer") || scopedIssuerAllowed(t, x, x.request, "other-employer") {
		t.Fatal("request scope not enforced")
	}
	var broad bool
	if err := x.engine.DB.Pool.QueryRow(context.Background(), `SELECT check_employer_hr_assignment($1,'binding-employer')`, x.f.other).Scan(&broad); err != nil || broad {
		t.Fatal("scoped access expanded into organization-wide assignment", err)
	}
	if _, err := x.engine.DB.Pool.Exec(context.Background(), `UPDATE request_issuer_grants SET expires_at=clock_timestamp()+interval '2 hours'`); err == nil {
		t.Fatal("runtime modified grant")
	}
	if _, err := x.f.pool.Exec(context.Background(), `UPDATE request_issuer_grants SET expires_at=clock_timestamp()+interval '2 hours'`); err == nil {
		t.Fatal("operator silently extended immutable mandate")
	}
	bindPortableHolder(t, x)
	if _, err := x.engine.Issue(context.Background(), x.f.other, x.request, "binding-employer"); err != nil {
		t.Fatal("narrow mandate failed existing authority, review and portable issuance gates", err)
	}
}

func TestRequestScopedIssuerRevocationLock(t *testing.T) {
	x := scopedIssuerSetup(t)
	grantScopedIssuer(t, x, x.f.other, "1 hour")
	ctx := context.Background()
	tx, err := x.engine.DB.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	var allowed bool
	if err = tx.QueryRow(ctx, `SELECT check_request_issuer_access($1,'binding-employer',$2)`, x.f.other, x.request).Scan(&allowed); err != nil || !allowed {
		t.Fatal("access lock", err)
	}
	revoke, err := x.f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer revoke.Rollback(ctx)
	if _, err = revoke.Exec(ctx, `SET LOCAL lock_timeout='100ms'`); err != nil {
		t.Fatal(err)
	}
	_, err = revoke.Exec(ctx, `UPDATE request_issuer_grants SET revoked_at=clock_timestamp(),revoked_by='fixture',revocation_reason='withdraw mandate'`)
	if err == nil {
		t.Fatal("revocation bypassed in-flight principal authorization lock")
	}
	if state, ok := err.(interface{ SQLState() string }); !ok || state.SQLState() != "55P03" {
		t.Fatal("expected bounded lock conflict", err)
	}
	_ = revoke.Rollback(ctx)
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	evidenceExec(t, x.f.pool, `UPDATE request_issuer_grants SET revoked_at=clock_timestamp(),revoked_by='fixture',revocation_reason='withdraw mandate'`)
	if scopedIssuerAllowed(t, x, x.request, "binding-employer") {
		t.Fatal("revoked access retained")
	}
}

func TestRequestScopedIssuerExpiryAndClaimChange(t *testing.T) {
	x := scopedIssuerSetup(t)
	grantScopedIssuer(t, x, x.f.other, "1 second")
	if !scopedIssuerAllowed(t, x, x.request, "binding-employer") {
		t.Fatal("fresh mandate denied")
	}
	time.Sleep(1100 * time.Millisecond)
	if scopedIssuerAllowed(t, x, x.request, "binding-employer") {
		t.Fatal("expired mandate accepted")
	}
	evidenceExec(t, x.f.pool, `UPDATE request_issuer_grants SET revoked_at=clock_timestamp(),revoked_by='fixture',revocation_reason='expired'`)
	grantScopedIssuer(t, x, x.f.other, "1 hour")
	evidenceExec(t, x.f.pool, `UPDATE evt_requests SET claim_snapshot=claim_snapshot||'{"changed":true}'::jsonb WHERE request_id=$1`, x.request)
	if scopedIssuerAllowed(t, x, x.request, "binding-employer") {
		t.Fatal("changed claim retained old mandate")
	}
}

func TestRequestScopedManualDispatch(t *testing.T) {
	x := scopedIssuerSetup(t)
	x.request = uuid.NewString()
	evidenceExec(t, x.f.pool, `UPDATE evt_employer_config SET dispatch_mode='MANUAL' WHERE employer_id='binding-employer'`)
	evidenceExec(t, x.f.pool, `INSERT INTO evt_requests(request_id,candidate_personid,employer_id,status,claim_snapshot)
 VALUES($1,$2,'binding-employer','SUBMITTED','{"primary_employment":{"title":"Managing Member (owner)"}}')`, x.request, x.f.principal)
	ctx := context.Background()
	dispatch := `SELECT dispatch_scoped_request($1,$2,'binding-employer','synthetic-operator','synthetic-approved-dispatch')`
	if _, err := x.f.pool.Exec(ctx, dispatch, x.f.other, x.request); err == nil {
		t.Fatal("dispatched without mandate")
	}
	grantScopedIssuer(t, x, x.f.other, "1 hour")
	if _, err := x.engine.DB.Pool.Exec(ctx, dispatch, x.f.other, x.request); err == nil {
		t.Fatal("runtime acquired owner dispatch operation")
	}
	if _, err := x.f.pool.Exec(ctx, dispatch, x.f.other, x.request); err != nil {
		t.Fatal(err)
	}
	if _, err := x.f.pool.Exec(ctx, dispatch, x.f.other, x.request); err == nil {
		t.Fatal("duplicate dispatch accepted")
	}
	var state string
	var signed, events int
	if err := x.f.pool.QueryRow(ctx, `SELECT status,(SELECT count(*) FROM evidence_issued_credentials WHERE request_id=$1),
 (SELECT count(*) FROM evt_request_events WHERE request_id=$1 AND event_type='ATTESTATION_DISPATCHED') FROM evt_requests WHERE request_id=$1`, x.request).Scan(&state, &signed, &events); err != nil || state != "ATTESTATION_PENDING" || signed != 0 || events != 1 {
		t.Fatal("dispatch conflated with approval or issuance", err, state, signed, events)
	}
}
