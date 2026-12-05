package httpapi

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestRuntimePoolConfiguration(t *testing.T) {
	db, err := openRuntimeSQL("postgres://fixture@127.0.0.1:1/fixture?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if db.Stats().MaxOpenConnections != 4 {
		t.Fatal("SQL limit not effective")
	}
	p, err := openRuntimePGX(context.Background(), "postgres://fixture@127.0.0.1:1/fixture?sslmode=disable&pool_max_conns=200&pool_min_conns=20")
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if p.Config().MaxConns != 4 || p.Config().MinConns > 4 {
		t.Fatal("DSN overrode hard pgx cap")
	}
	for _, dsn := range []string{"postgres://fixture:NONSECRET_TEST_MARKER@%broken/fixture"} {
		if _, e := openRuntimeSQL(dsn); e == nil || strings.Contains(e.Error(), "NONSECRET_TEST_MARKER") {
			t.Fatal("SQL configuration failure leaked input or accepted malformed URI")
		}
		if _, e := openRuntimePGX(context.Background(), dsn); e == nil || strings.Contains(e.Error(), "NONSECRET_TEST_MARKER") {
			t.Fatal("pgx configuration failure leaked input or accepted malformed URI")
		}
	}
}

func TestRuntimePoolsEnforceContentionLimit(t *testing.T) {
	dsn := os.Getenv("CVERA_AUTHORITY_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("isolated PostgreSQL fixture not configured")
	}
	u, e := url.Parse(dsn)
	if e != nil || u.Hostname() != "127.0.0.1" || u.Path != "/cvera_authority_test" || u.User.Username() != "cvera_test" {
		t.Fatal("refusing non-fixture database")
	}
	ctx := context.Background()
	db, e := openRuntimeSQL(dsn)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	pool, e := openRuntimePGX(ctx, dsn)
	if e != nil {
		t.Fatal(e)
	}
	defer pool.Close()
	var sqlHeld []*sql.Conn
	var pgxHeld []*pgxpool.Conn
	defer func() {
		for _, c := range sqlHeld {
			c.Close()
		}
		for _, c := range pgxHeld {
			c.Release()
		}
	}()
	for i := 0; i < 4; i++ {
		c, e := db.Conn(ctx)
		if e != nil {
			t.Fatal(e)
		}
		sqlHeld = append(sqlHeld, c)
		p, e := pool.Acquire(ctx)
		if e != nil {
			t.Fatal(e)
		}
		pgxHeld = append(pgxHeld, p)
	}
	for _, acquire := range []func(context.Context) error{
		func(c context.Context) error {
			v, e := db.Conn(c)
			if e == nil {
				v.Close()
			}
			return e
		},
		func(c context.Context) error {
			v, e := pool.Acquire(c)
			if e == nil {
				v.Release()
			}
			return e
		},
	} {
		bounded, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
		if acquire(bounded) == nil {
			cancel()
			t.Fatal("fifth connection bypassed effective cap")
		}
		cancel()
	}
	if db.Stats().OpenConnections != 4 || db.Stats().WaitCount < 1 || pool.Stat().TotalConns() != 4 {
		t.Fatal("runtime contention counters do not substantiate cap")
	}
}
