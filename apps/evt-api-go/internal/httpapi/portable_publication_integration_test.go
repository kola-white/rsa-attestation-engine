package httpapi

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	evtdb "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/db"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evt"
	pub "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portablepublication"
)

func publicationSetup(t *testing.T) (issuedFixture, *evtdb.DB) {
	t.Helper()
	x := scopedIssuerSetup(t, "https://publication.example.invalid/scope/status.jwt")
	evidenceExec(t, x.f.pool, employerSQL(t, "../../migrations/000026_portable_publication_outbox.sql"))
	ctx := context.Background()
	var count int
	if err := x.f.pool.QueryRow(ctx, `SELECT count(*) FROM portable_publication_configs`).Scan(&count); err != nil || count != 0 {
		t.Fatal("migration activated publication", err)
	}
	configID := uuid.NewString()
	evidenceExec(t, x.f.pool, `INSERT INTO portable_publication_configs(config_id,authorization_id,employer_id,issuer_id,root_kid,trust_uri,status_uri,approved_by,basis_ref) VALUES($1,$2,'binding-employer','https://cvera.app',$3,'https://publication.example.invalid/scope/trust.jwt','https://publication.example.invalid/scope/status.jwt','synthetic-operator','local-fixture')`, configID, x.authorityID, x.engine.Signer.(*evt.AttestationSigner).KeyID())
	evidenceExec(t, x.f.pool, `INSERT INTO portable_publication_control(config_id,changed_by,basis_ref) VALUES($1,'synthetic-operator','local-fixture')`, configID)
	return x, &evtdb.DB{Pool: x.f.pool}
}

type publicationMemory struct {
	mu      sync.Mutex
	objects map[string]pub.Object
	serial  int
}

func (m *publicationMemory) Get(_ context.Context, k string) (pub.Object, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	o, ok := m.objects[k]
	if !ok {
		return o, pub.ErrAbsent
	}
	return o, nil
}
func (m *publicationMemory) Put(_ context.Context, k string, b []byte, _ string, rev string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	old, ok := m.objects[k]
	if (ok && rev != old.Revision) || (!ok && rev != "") {
		return pub.ErrDistribution
	}
	m.serial++
	m.objects[k] = pub.Object{Body: append([]byte(nil), b...), Revision: fmt.Sprint(m.serial)}
	return nil
}

func TestPortablePublicationLeaseAndDistribution(t *testing.T) {
	x, d := publicationSetup(t)
	ctx := context.Background()
	role := createEmployerProbeRole(t, x.f.pool)
	evidenceExec(t, x.f.pool, `ALTER ROLE `+pgx.Identifier{role}.Sanitize()+` LOGIN CONNECTION LIMIT 1`)
	tx, err := x.f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT set_config('cvera.publication_role',$1,true)`, role); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, employerSQL(t, "../../operations/portable-publication-privileges.sql")); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	pc := x.f.pool.Config().Copy()
	pc.MaxConns = 1
	pc.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, `SET ROLE `+pgx.Identifier{role}.Sanitize())
		return err
	}
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	d = &evtdb.DB{Pool: pool}
	for _, query := range []string{`SELECT * FROM portable_publication_configs`, `SELECT * FROM portable_publications`, `SELECT * FROM authority_authorizations`, `SELECT nextval('portable_publication_version')`} {
		_, err := pool.Exec(ctx, query)
		if e, ok := err.(interface{ SQLState() string }); !ok || e.SQLState() != "42501" {
			t.Fatal("publisher acquired unbounded access", err)
		}
	}
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- d.WithPublicationLease(ctx, func(s *evtdb.PublicationSession) error { close(entered); <-release; return nil })
	}()
	<-entered
	// Use the independent operator pool for contention: the publisher itself has
	// one connection and must not deadlock through nested pool acquisition.
	if err := (&evtdb.DB{Pool: x.f.pool}).WithPublicationLease(ctx, func(*evtdb.PublicationSession) error { t.Error("overlapping publisher acquired lease"); return nil }); err == nil {
		t.Error("overlap not rejected")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	store := &publicationMemory{objects: map[string]pub.Object{}}
	// No committed issuance is needed to refresh an authorized empty cohort.
	v, err := d.PublishPortable(ctx, x.engine.Signer.(*evt.AttestationSigner), store, "synthetic-scope", "https://publication.example.invalid/scope")
	if err != nil || v != 1 {
		t.Fatal("publication pipeline", err)
	}
	if p, err := d.PendingPublication(ctx); err != nil || p != nil {
		t.Fatal("pipeline did not durably confirm", err)
	}
	if len(store.objects) != 5 {
		t.Fatal("unexpected public surface")
	}
	v2, err := d.PublishPortable(ctx, x.engine.Signer.(*evt.AttestationSigner), store, "synthetic-scope", "https://publication.example.invalid/scope")
	if err != nil || v2 <= v {
		t.Fatal("refresh after lease release", err)
	}
}

func TestPortablePublicationOutbox(t *testing.T) {
	x, d := publicationSetup(t)
	ctx := context.Background()
	// Application runtime does not acquire publisher capabilities accidentally.
	for _, sql := range []string{`SELECT portable_publication_source()`, `SELECT pending_portable_publication()`, `SELECT attempt_portable_publication(1)`, `SELECT * FROM portable_publications`} {
		_, err := x.engine.DB.Pool.Exec(ctx, sql)
		if e, ok := err.(interface{ SQLState() string }); !ok || e.SQLState() != "42501" {
			t.Fatal("runtime crossed publication boundary", err)
		}
	}
	bindPortableHolder(t, x)
	grantScopedIssuer(t, x, x.f.other, "1 hour")
	if _, err := x.engine.Issue(ctx, x.f.other, x.request, "binding-employer"); err != nil {
		t.Fatal(err)
	}
	intent, err := d.PreparePublication(ctx, x.engine.Signer.(*evt.AttestationSigner))
	if err != nil {
		t.Fatal("prepare", err)
	}
	if intent.Version != 1 || intent.StatusIndexFloor != 0 || intent.AuthorityPosition < 1 || intent.TrustJWS == "" || intent.StatusJWS == "" {
		t.Fatal("incomplete committed source")
	}
	pending, err := d.PendingPublication(ctx)
	if err != nil || pending == nil || pending.TrustJWS != intent.TrustJWS || pending.StatusSHA256 != intent.StatusSHA256 {
		t.Fatal("restart lost exact intent", err)
	}
	if _, err = d.PreparePublication(ctx, x.engine.Signer.(*evt.AttestationSigner)); err == nil {
		t.Fatal("concurrent replacement of pending bytes")
	}
	if err = d.ConfirmPublication(ctx, intent); err == nil {
		t.Fatal("confirmed without durable attempt")
	}
	if _, err = x.f.pool.Exec(ctx, `UPDATE portable_publications SET trust_jws='replacement'`); err == nil {
		t.Fatal("changed prepared body")
	}
	if err = d.AttemptPublication(ctx, intent.Version); err != nil {
		t.Fatal(err)
	}
	if err = d.AttemptPublication(ctx, intent.Version); err != nil {
		t.Fatal("attempt retry", err)
	}
	wrong := intent
	wrong.StatusSHA256 = intent.TrustSHA256
	if err = d.ConfirmPublication(ctx, wrong); err == nil {
		t.Fatal("confirmed wrong public bytes")
	}
	if err = d.ConfirmPublication(ctx, intent); err != nil {
		t.Fatal(err)
	}
	if pending, err = d.PendingPublication(ctx); err != nil || pending != nil {
		t.Fatal("confirmation not retained", err)
	}
	if _, err = x.f.pool.Exec(ctx, `DELETE FROM portable_publications`); err == nil {
		t.Fatal("deleted publication history")
	}
	next, err := d.PreparePublication(ctx, x.engine.Signer.(*evt.AttestationSigner))
	if err != nil || next.Version <= intent.Version {
		t.Fatal("lost monotonic publication history", err)
	}
	if next.CapturedAt.Before(intent.CapturedAt) || !next.ExpiresAt.After(time.Now()) {
		t.Fatal("untrusted publication clock")
	}
}

func TestPortablePublicationRejectsCounterRollback(t *testing.T) {
	x, d := publicationSetup(t)
	ctx := context.Background()
	bindPortableHolder(t, x)
	grantScopedIssuer(t, x, x.f.other, "1 hour")
	if _, err := x.engine.Issue(ctx, x.f.other, x.request, "binding-employer"); err != nil {
		t.Fatal(err)
	}
	i, err := d.PreparePublication(ctx, x.engine.Signer.(*evt.AttestationSigner))
	if err != nil {
		t.Fatal(err)
	}
	if err = d.AttemptPublication(ctx, i.Version); err != nil {
		t.Fatal(err)
	}
	if err = d.ConfirmPublication(ctx, i); err != nil {
		t.Fatal(err)
	}
	evidenceExec(t, x.f.pool, `SELECT setval('portable_publication_version',1,false)`)
	if _, err = d.PreparePublication(ctx, x.engine.Signer.(*evt.AttestationSigner)); err == nil {
		t.Fatal("counter rollback accepted")
	}
}
