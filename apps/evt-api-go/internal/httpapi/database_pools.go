package httpapi

import (
	"context"
	"database/sql"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Four connections per API pool keep one process within eight backend slots.
// Two API processes, two Kratos/Courier pairs, and four operator connections
// use at most 40 of the managed target's 47 non-reserved slots.
const runtimePoolLimit = 4

func openRuntimeSQL(dsn string) (*sql.DB, error) {
	if _, err := pgx.ParseConfig(dsn); err != nil {
		return nil, errors.New("invalid SQL database configuration")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, errors.New("invalid SQL database configuration")
	}
	db.SetMaxOpenConns(runtimePoolLimit)
	return db, nil
}

func openRuntimePGX(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("invalid pgx database configuration")
	}
	cfg.MaxConns = runtimePoolLimit
	// Clamp a configured minimum as well; it must not invalidate the hard cap.
	if cfg.MinConns > runtimePoolLimit {
		cfg.MinConns = runtimePoolLimit
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, errors.New("pgx pool initialization failed")
	}
	return pool, nil
}
