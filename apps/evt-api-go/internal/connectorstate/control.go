package connectorstate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"time"
)

// InstallInitial is an explicit owner-only operation, never an application
// startup hook. Its temporary enabled state is confined to this transaction;
// it commits disabled, with genuine readiness false. An installed namespace
// cannot be initialized again, even if its trust record is missing.
func (s *SQLStore) InstallInitial(ctx context.Context, key string, snapshot []byte) (string, error) {
	return s.initial(ctx, key, snapshot, true)
}
func (s *SQLStore) ReconcileInitial(ctx context.Context, key string, snapshot []byte) (string, error) {
	return s.initial(ctx, key, snapshot, false)
}
func (s *SQLStore) initial(ctx context.Context, key string, snapshot []byte, allowInstall bool) (string, error) {
	if len(key) != 43 || !identifier.MatchString(key) || len(snapshot) == 0 || len(snapshot) > 2<<20 || !json.Valid(snapshot) {
		return "", ErrUnavailable
	}
	tx, e := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if e != nil {
		return "", ErrUnavailable
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, `SET LOCAL ROLE cvera_data_owner;SET LOCAL statement_timeout='10s';SET LOCAL lock_timeout='3s'`); e != nil {
		return "", ErrUnavailable
	}
	var owner bool
	if tx.QueryRowContext(ctx, `SELECT current_user='cvera_data_owner' AND (SELECT relowner=current_user::regrole FROM pg_class WHERE oid='public.connector_control'::regclass)`).Scan(&owner) != nil || !owner {
		return "", ErrUnavailable
	}
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('cvera.connector-state.v1',0))`); e != nil {
		return "", ErrUnavailable
	}
	var enabled, installed, genuine bool
	var epoch, installRef string
	if tx.QueryRowContext(ctx, `SELECT enabled,installed,genuine_ready,recovery_epoch,install_ref FROM public.connector_control WHERE singleton FOR UPDATE`).Scan(&enabled, &installed, &genuine, &epoch, &installRef) != nil || enabled || genuine || epoch != s.epoch {
		return "", ErrUnavailable
	}
	sum := sha256.Sum256(snapshot)
	expectedRef := "mcp03-initial/" + key + "/" + hex.EncodeToString(sum[:])
	contextTX := context.WithValue(ctx, txKey{s}, tx)
	if installed {
		if installRef != expectedRef {
			return "", ErrConflict
		}
		// Reconcile only an exact already-committed initial installation. This
		// read-only branch cannot reset or replace a missing/different record.
		var n int
		if tx.QueryRowContext(ctx, `SELECT count(*) FROM public.connector_records`).Scan(&n) != nil || n != 1 {
			return "", ErrConflict
		}
		if _, e = tx.ExecContext(ctx, `UPDATE public.connector_control SET enabled=true WHERE singleton`); e != nil {
			return "", ErrUnavailable
		}
		r, e := s.Get(contextTX, "trust", key)
		if e != nil || !r.Active || !bytes.Equal(r.Value, snapshot) {
			return "", ErrConflict
		}
		return "RECONCILED_DISABLED", nil // deferred rollback preserves disabled state
	}
	if !allowInstall {
		return "", ErrConflict
	}
	var n int
	if tx.QueryRowContext(ctx, `SELECT count(*) FROM public.connector_records`).Scan(&n) != nil || n != 0 {
		return "", ErrConflict
	}
	if _, e = tx.ExecContext(ctx, `UPDATE public.connector_control SET enabled=true,installed=true,install_ref=$1,genuine_ready=false WHERE singleton`, expectedRef); e != nil {
		return "", ErrUnavailable
	}
	if e = s.Put(contextTX, Record{Kind: "trust", Key: key, Value: snapshot, Expires: time.Now().Add(30 * 24 * time.Hour), Active: true}); e != nil {
		return "", e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE public.connector_control SET enabled=false,genuine_ready=false WHERE singleton`); e != nil {
		return "", ErrUnavailable
	}
	if e = tx.Commit(); e != nil {
		return "", ErrUnavailable
	}
	return "INSTALLED_DISABLED", nil
}

// HoldOwner is negative-only recovery control. It preserves all records and
// cannot activate a connector, issuer, reviewer or publication permission.
func (s *SQLStore) HoldOwner(ctx context.Context) error {
	tx, e := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if e != nil {
		return ErrUnavailable
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, `SET LOCAL ROLE cvera_data_owner;SET LOCAL statement_timeout='10s';SET LOCAL lock_timeout='3s'`); e != nil {
		return ErrUnavailable
	}
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('cvera.connector-state.v1',0))`); e != nil {
		return ErrUnavailable
	}
	result, e := tx.ExecContext(ctx, `UPDATE public.connector_control SET enabled=false,genuine_ready=false WHERE singleton AND recovery_epoch=$1`, s.epoch)
	if e != nil {
		return ErrUnavailable
	}
	n, e := result.RowsAffected()
	if e != nil || n != 1 {
		return ErrConflict
	}
	if e = tx.Commit(); e != nil {
		return ErrUnavailable
	}
	return nil
}
