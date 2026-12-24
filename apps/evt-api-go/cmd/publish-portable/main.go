// publish-portable is an operator-only publisher; default remains single-shot.
// Explicit --watch repeats the same journaled operation at a fixed five-minute
// cadence. No listener is started and API deployment never activates it.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"os/signal"
	"path"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/config"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/db"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evt"
	pub "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portablepublication"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/storage"
)

const publisherRoleQuery = `SELECT r.rolname=$1 AND r.rolcanlogin AND NOT r.rolsuper AND NOT r.rolcreaterole AND NOT r.rolcreatedb AND NOT r.rolbypassrls AND NOT r.rolinherit AND NOT r.rolreplication AND r.rolconnlimit=1 AND r.rolvaliduntil IS NOT NULL AND r.rolvaliduntil <> 'infinity'::timestamptz AND clock_timestamp()+interval '120 seconds'<r.rolvaliduntil AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid) FROM pg_roles r WHERE r.rolname=current_user`

func run(ctx context.Context) (int64, error) { return execute(ctx, false) }

func execute(ctx context.Context, authorizationOnly bool) (int64, error) {
	invalid := errors.New("publication_unavailable")
	if !authorizationOnly && (recoveryAdmission(os.Getenv("PORTABLE_PUBLICATION_RECOVERY_HEALTH"), time.Now()) != nil || reserveAdmission() != nil) {
		return 0, invalid
	}
	// Secret values arrive only through the restricted service environment, never
	// flags or output. The publisher uses a separate least-privilege DB principal.
	dsn := os.Getenv("PORTABLE_PUBLICATION_DB_URL")
	u, err := url.Parse(dsn)
	if err != nil || !strings.HasPrefix(u.Hostname(), "private-") || u.Query().Get("sslmode") != "verify-full" || u.Query().Get("sslrootcert") == "" {
		return 0, invalid
	}
	pc, err := pgxpool.ParseConfig(dsn)
	if err != nil || pc.ConnConfig.TLSConfig == nil || pc.ConnConfig.TLSConfig.InsecureSkipVerify || pc.ConnConfig.TLSConfig.RootCAs == nil || pc.ConnConfig.TLSConfig.ServerName != u.Hostname() {
		return 0, invalid
	}
	pc.MaxConns, pc.MinConns = 1, 0
	pc.MaxConnLifetime = 10 * time.Minute
	pc.ConnConfig.ConnectTimeout = 10 * time.Second
	pc.ConnConfig.RuntimeParams["application_name"] = "cvera-portable-publisher"
	pc.ConnConfig.RuntimeParams["statement_timeout"] = "45000"
	pc.ConnConfig.RuntimeParams["lock_timeout"] = "5000"
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		return 0, invalid
	}
	defer pool.Close()
	var eligibleRole bool
	if err = pool.QueryRow(ctx, publisherRoleQuery, "cvera_portable_publisher").Scan(&eligibleRole); err != nil || !eligibleRole {
		return 0, invalid
	}
	if authorizationOnly {
		return 0, nil // Read-only diagnostic; never prepares or signs a publication.
	}
	prefix, base := os.Getenv("PORTABLE_PUBLICATION_PREFIX"), os.Getenv("PORTABLE_PUBLICATION_BASE_URL")
	bu, e1 := url.Parse(base)
	endpoint, e2 := url.Parse(os.Getenv("DO_ENDPOINT"))
	if !strings.HasPrefix(prefix, "portable/") || path.Clean(prefix) != prefix || strings.Contains(prefix, "\\") || e1 != nil || bu.Scheme != "https" || bu.Hostname() == "" || bu.User != nil || bu.RawQuery != "" || bu.Fragment != "" || strings.HasSuffix(base, "/") || e2 != nil || endpoint.Scheme != "https" || endpoint.Hostname() != os.Getenv("DO_REGION")+".digitaloceanspaces.com" || endpoint.Port() != "" || (endpoint.Path != "" && endpoint.Path != "/") || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return 0, invalid
	}
	file := os.Getenv("PORTABLE_PUBLICATION_SIGNER_PATH")
	st, err := os.Lstat(file)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0027 != 0 {
		return 0, invalid
	}
	signer, err := evt.NewAttestationSignerFromPEMPath(file)
	if err != nil {
		return 0, invalid
	}
	sc := config.SpacesConfig{AccessKey: os.Getenv("DO_SPACES_KEY"), SecretKey: os.Getenv("DO_SPACES_SECRET"), Region: os.Getenv("DO_REGION"), Endpoint: endpoint.String(), Bucket: os.Getenv("DO_SPACE")}
	if sc.AccessKey == "" || sc.SecretKey == "" || sc.Region == "" || sc.Bucket == "" {
		return 0, invalid
	}
	store, err := storage.NewS3Store(ctx, sc)
	if err != nil {
		return 0, invalid
	}
	var previous *pub.Predecessor
	if file := os.Getenv("PORTABLE_PUBLICATION_PREDECESSOR"); file != "" {
		previous, err = readPredecessor(file)
		if err != nil {
			return 0, invalid
		}
	}
	version, err := (&db.DB{Pool: pool}).PublishPortableWithPredecessor(ctx, signer, storage.PublicationObjects{Store: store, Prefix: prefix}, prefix, base, previous)
	if err != nil {
		return 0, invalid
	}
	return version, nil
}
func main() {
	parent, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if len(os.Args) > 1 {
		if len(os.Args) == 2 && os.Args[1] == "--check-authorization" {
			ctx, cancel := context.WithTimeout(parent, 120*time.Second)
			defer cancel()
			_, err := execute(ctx, true)
			if err != nil {
				_ = json.NewEncoder(os.Stderr).Encode(map[string]string{"outcome": "PUBLISHER_AUTHORIZATION_UNCONFIRMED"})
				os.Exit(1)
			}
			_ = json.NewEncoder(os.Stdout).Encode(map[string]string{"outcome": "PUBLISHER_AUTHORIZATION_CONFIRMED_NOT_PUBLISHED", "utc": time.Now().UTC().Format(time.RFC3339)})
			return
		}
		if len(os.Args) != 2 || os.Args[1] != "--watch" {
			os.Exit(1)
		}
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		watch(parent, ticker.C, 120*time.Second, run, emit)
		return
	}
	ctx, cancel := context.WithTimeout(parent, 120*time.Second)
	defer cancel()
	version, err := run(ctx)
	emit(version, err)
	if err != nil {
		os.Exit(1)
	}
}
func emit(version int64, err error) {
	if err != nil {
		_ = json.NewEncoder(os.Stderr).Encode(map[string]string{"outcome": "PUBLICATION_UNCONFIRMED", "utc": time.Now().UTC().Format(time.RFC3339)})
		return
	}
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"outcome": "PUBLICATION_CONFIRMED", "version": version, "utc": time.Now().UTC().Format(time.RFC3339)})
}

// A single sequential worker: no overlapping publication or deadline extension.
// Every retry goes through the existing durable pending-intent reconciliation,
// publisher lease, scope/authority/key window checks and fixed destination.
func watch(ctx context.Context, ticks <-chan time.Time, timeout time.Duration, publish func(context.Context) (int64, error), report func(int64, error)) {
	for {
		if ctx.Err() != nil {
			return
		}
		job, cancel := context.WithTimeout(ctx, timeout)
		v, e := publish(job)
		cancel()
		report(v, e)
		select {
		case <-ctx.Done():
			return
		case _, ok := <-ticks:
			if !ok {
				return
			}
		}
	}
}
