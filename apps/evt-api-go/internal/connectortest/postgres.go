// Package connectortest supplies disposable, loopback-only database fixtures.
// Production code must not import this package.
package connectortest

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
)

type Fixture struct {
	Admin, Runtime *sql.DB
	Epoch          string
}

func Postgres(t testing.TB) Fixture {
	t.Helper()
	dsn := os.Getenv("CVERA_CONNECTOR_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("CVERA_CONNECTOR_TEST_DATABASE_URL not set; isolated PostgreSQL fixture required")
	}
	u, e := url.Parse(dsn)
	if e != nil || u.User == nil || u.User.Username() != "cvera_test" || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost") || (!strings.HasPrefix(u.Path, "/cvera_mcp_test") && u.Path != "/cvera_authority_test") {
		t.Fatal("refusing non-local connector test database")
	}
	admin, e := sql.Open("pgx", dsn)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { admin.Close() })
	if e = admin.Ping(); e != nil {
		t.Fatal(e)
	}
	// Roles are cluster-wide, while advisory locks are database-local. Serialize
	// their creation in the shared bootstrap database, not each new fixture DB.
	_, e = admin.Exec(`DO $roles$ BEGIN
 PERFORM pg_advisory_xact_lock(hashtextextended('cvera.connector-test-roles',0));
 IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='cvera_data_owner') THEN CREATE ROLE cvera_data_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='cvera_api_runtime') THEN CREATE ROLE cvera_api_runtime LOGIN PASSWORD 'connector_runtime_test' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='connector_intruder') THEN CREATE ROLE connector_intruder NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;END IF;
 END $roles$;`)
	if e != nil {
		t.Fatal(e)
	}
	name := "cvera_mcp_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, e = admin.Exec(`CREATE DATABASE ` + name); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if _, e := admin.Exec(`DROP DATABASE ` + name + ` WITH(FORCE)`); e != nil {
			t.Error(e)
		}
	})
	u.Path = "/" + name
	owner, e := sql.Open("pgx", u.String())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { owner.Close() })
	_, e = owner.Exec(`
 ALTER SCHEMA public OWNER TO cvera_data_owner;
 SET ROLE cvera_data_owner;
 CREATE TABLE public.portable_lifecycle_receipts(synthetic_stub boolean);
 CREATE TABLE public.protected_synthetic_marker(value text NOT NULL);
 INSERT INTO public.protected_synthetic_marker VALUES('synthetic-not-human-adjudication');
 ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO connector_intruder,cvera_api_runtime;
 ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT EXECUTE ON FUNCTIONS TO connector_intruder,cvera_api_runtime;`)
	if e != nil {
		t.Fatal(e)
	}
	_, file, _, _ := runtime.Caller(0)
	b, e := os.ReadFile(filepath.Join(filepath.Dir(file), "../../migrations/000029_connector_state.sql"))
	if e != nil {
		t.Fatal(e)
	}
	// One dedicated connection retains SET ROLE across the migration; the pool
	// is not used to infer session-local role state.
	c, e := owner.Conn(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	if _, e = c.ExecContext(context.Background(), `SET ROLE cvera_data_owner;`+string(b)+`RESET ROLE;`); e != nil {
		t.Fatal(e)
	}
	epoch := strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, e = owner.Exec(`UPDATE public.connector_control SET enabled=true,installed=true,install_ref='isolated-synthetic-fixture-not-genuine-acceptance',recovery_epoch=$1`, epoch); e != nil {
		t.Fatal(e)
	}
	u.User = url.UserPassword("cvera_api_runtime", "connector_runtime_test")
	rt, e := sql.Open("pgx", u.String())
	if e != nil {
		t.Fatal(e)
	}
	rt.SetMaxOpenConns(4)
	t.Cleanup(func() { rt.Close() })
	if e = rt.Ping(); e != nil {
		t.Fatal(e)
	}
	return Fixture{owner, rt, epoch}
}
