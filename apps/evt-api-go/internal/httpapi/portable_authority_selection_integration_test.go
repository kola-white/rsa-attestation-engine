package httpapi

import (
	"context"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	evtdb "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/db"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/requestbinding"
	"strings"
	"testing"
)

func TestPortableSelectedAuthorityPin(t *testing.T) {
	for _, scenario := range []string{"valid", "missing configuration", "missing selected authority"} {
		t.Run(scenario, func(t *testing.T) {
			var x issuedFixture
			if scenario == "missing configuration" {
				x = scopedIssuerSetup(t, "https://publication.example.invalid/scope/status.jwt")
				evidenceExec(t, x.f.pool, employerSQL(t, "../../migrations/000026_portable_publication_outbox.sql"))
			} else {
				x, _ = publicationSetup(t)
			}
			if scenario == "missing selected authority" {
				id := uuid.NewString()
				evidenceExec(t, x.f.pool, `INSERT INTO portable_publication_configs(config_id,authorization_id,employer_id,issuer_id,root_kid,trust_uri,status_uri,approved_by,basis_ref) SELECT $1,'missing-fresh-authorization',employer_id,issuer_id,root_kid,trust_uri,status_uri,'synthetic-operator','synthetic-fresh-selection' FROM portable_publication_configs`, id)
				evidenceExec(t, x.f.pool, `UPDATE portable_publication_control SET config_id=$1,changed_at=clock_timestamp(),changed_by='synthetic-operator',basis_ref='synthetic-selection'`, id)
			}
			grantScopedIssuer(t, x, x.f.other, "1 hour")
			bindPortableHolder(t, x)
			role := createEmployerProbeRole(t, x.f.pool)
			var schema string
			if err := x.f.pool.QueryRow(context.Background(), `SELECT current_schema()`).Scan(&schema); err != nil {
				t.Fatal(err)
			}
			evidenceExec(t, x.f.pool, `ALTER DEFAULT PRIVILEGES IN SCHEMA `+pgx.Identifier{schema}.Sanitize()+` GRANT EXECUTE ON FUNCTIONS TO `+pgx.Identifier{role}.Sanitize())
			evidenceExec(t, x.f.pool, employerSQL(t, "../../migrations/000027_portable_authority_selection.sql"))
			ctx := context.Background()
			var leaked int
			if err := x.f.pool.QueryRow(ctx, `SELECT count(*) FROM pg_proc WHERE pronamespace=current_schema()::regnamespace AND proname IN ('portable_issuance_authorization','prepare_portable_issuance','prepare_request_evidence','commit_bound_issuance','prepare_portable_issuance_before_publication','prepare_request_evidence_before_publication','commit_bound_issuance_before_publication') AND has_function_privilege($1,oid,'EXECUTE')`, role).Scan(&leaked); err != nil || leaked != 0 {
				t.Fatal("hostile default function privileges retained", leaked, err)
			}
			for _, query := range []string{`SELECT portable_issuance_authorization('binding-employer')`, `SELECT prepare_portable_issuance_before_publication(NULL,NULL,NULL,NULL)`, `SELECT prepare_request_evidence_before_publication(NULL,NULL,NULL)`, `SELECT commit_bound_issuance_before_publication(NULL,NULL,NULL,NULL,NULL,NULL)`} {
				_, err := x.engine.DB.Pool.Exec(ctx, query)
				if state, ok := err.(interface{ SQLState() string }); !ok || state.SQLState() != "42501" {
					t.Fatal("private helper exposed", err)
				}
			}
			if scenario == "valid" {
				_, err := x.engine.DB.Pool.Exec(ctx, `SELECT commit_bound_issuance($1,$2,'binding-employer',$3,'local-synthetic-token','{"evidence_binding":{"authority_grant_id":"historical:other"}}'::jsonb)`, x.f.other, x.request, x.engine.Signer.KeyID())
				if state, ok := err.(interface{ SQLState() string }); !ok || state.SQLState() != "23514" {
					t.Fatal("unselected authority passed persistence boundary", err)
				}
			}
			var ready requestbinding.Result
			readinessErr := x.engine.DB.WithTx(ctx, func(tx pgx.Tx) error {
				var err error
				ready, err = requestbinding.Prepare(ctx, tx, x.f.other, x.request, "binding-employer", evtdb.LoadBoundedAuthoritySnapshot)
				return err
			})
			if scenario == "valid" {
				if readinessErr != nil || !ready.Eligible || !strings.HasPrefix(ready.AuthorityGrantID, x.authorityID+":") {
					t.Fatal("readiness did not use selected authority", ready.Reason, readinessErr)
				}
			} else if readinessErr == nil || ready.Eligible {
				t.Fatal("readiness fell back to historical authority")
			}
			result, err := x.engine.Issue(ctx, x.f.other, x.request, "binding-employer")
			if scenario == "valid" {
				if err != nil || result.Credential == "" {
					t.Fatal("selected mandate denied", err)
				}
				var grant string
				if err = x.f.pool.QueryRow(ctx, `SELECT signed_claims->'evidence_binding'->>'authority_grant_id' FROM evidence_issued_credentials WHERE request_id=$1`, x.request).Scan(&grant); err != nil || !strings.HasPrefix(grant, x.authorityID+":") {
					t.Fatal("issued outside selected authority", err)
				}
			} else {
				if err == nil || result.Credential != "" {
					t.Fatal("missing selected scope fell back to historical authority")
				}
				var count int
				if err = x.f.pool.QueryRow(ctx, `SELECT count(*) FROM evidence_issued_credentials WHERE request_id=$1`, x.request).Scan(&count); err != nil || count != 0 {
					t.Fatal("failed selection persisted credential", count, err)
				}
			}
		})
	}
}
