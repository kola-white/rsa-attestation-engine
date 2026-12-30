package connectorstate

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// RecoveryArchive contains only the existing encrypted namespace and opaque
// metadata. Retain it in protected external evidence before applying recovery.
// It is not an input accepted by an application endpoint.
type RecoveryArchive struct {
	Contract    string         `json:"contract"`
	EpochSHA256 string         `json:"epochSHA256"`
	Records     []SealedRecord `json:"records"`
}
type SealedRecord struct {
	Record     Record `json:"record"` // Value must be absent; ciphertext only below.
	Ciphertext []byte `json:"ciphertext"`
}

func recoveryHash(raw []byte) string { b := sha256.Sum256(raw); return hex.EncodeToString(b[:]) }

var reviewerGeneration = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

// A private synthetic checkpoint is not a genuine public trust pin. Recognize
// only the exact existing partition and consistent opaque metadata; malformed
// lookalikes remain unexpected trust records and fail the genuine selector.
// The caller still authenticates every record with the outer storage cipher.
func reviewerTrustRecord(r Record) bool {
	if r.Kind != "trust" {
		return false
	}
	rest, ok := strings.CutPrefix(r.Key, ReviewerSamplePrefix)
	if !ok {
		return false
	}
	generation, key, ok := strings.Cut(rest, "/")
	if !ok || !reviewerGeneration.MatchString(generation) || len(key) > 160 || !identifier.MatchString(key) {
		return false
	}
	prefix := ReviewerSamplePrefix + generation + "/"
	for _, field := range []string{r.Subject, r.RequestID} {
		if field == "" {
			continue
		}
		value, ok := strings.CutPrefix(field, prefix)
		if !ok || len(value) > 160 || !identifier.MatchString(value) {
			return false
		}
	}
	return true
}

func (s *SQLStore) ownerRecoveryTX(ctx context.Context) (*sql.Tx, error) {
	tx, e := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if e != nil {
		return nil, ErrUnavailable
	}
	fail := func() (*sql.Tx, error) { tx.Rollback(); return nil, ErrUnavailable }
	if _, e = tx.ExecContext(ctx, `SET LOCAL ROLE cvera_data_owner;SET LOCAL statement_timeout='10s';SET LOCAL lock_timeout='3s'`); e != nil {
		return fail()
	}
	var valid bool
	if tx.QueryRowContext(ctx, `SELECT current_user='cvera_data_owner' AND (SELECT count(*)=2 FROM pg_class WHERE oid IN ('public.connector_control'::regclass,'public.connector_records'::regclass) AND relowner=current_user::regrole AND NOT relrowsecurity AND NOT relforcerowsecurity)`).Scan(&valid) != nil || !valid {
		return fail()
	}
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('cvera.connector-state.v1',0))`); e != nil {
		return fail()
	}
	var disabled bool
	if tx.QueryRowContext(ctx, `SELECT NOT enabled AND installed AND NOT genuine_ready FROM public.connector_control WHERE singleton FOR UPDATE`).Scan(&disabled) != nil || !disabled {
		return fail()
	}
	return tx, nil
}
func (s *SQLStore) captureTX(ctx context.Context, tx *sql.Tx) (RecoveryArchive, error) {
	var epoch string
	if tx.QueryRowContext(ctx, `SELECT recovery_epoch FROM public.connector_control WHERE singleton`).Scan(&epoch) != nil || epoch != s.epoch {
		return RecoveryArchive{}, ErrConflict
	}
	rows, e := tx.QueryContext(ctx, `SELECT kind,record_key,subject,request_id,expires_at,active,payload_revision,payload FROM public.connector_records ORDER BY kind,record_key`)
	if e != nil {
		return RecoveryArchive{}, ErrUnavailable
	}
	defer rows.Close()
	a := RecoveryArchive{Contract: "cvera.mcp03.encrypted-recovery.v1", EpochSHA256: recoveryHash([]byte(s.epoch)), Records: []SealedRecord{}}
	total := 0
	for rows.Next() {
		var v SealedRecord
		r := &v.Record
		if rows.Scan(&r.Kind, &r.Key, &r.Subject, &r.RequestID, &r.Expires, &r.Active, &r.Revision, &v.Ciphertext) != nil {
			return RecoveryArchive{}, ErrUnavailable
		}
		total += len(v.Ciphertext)
		if len(a.Records) >= 100000 || total > 268435456 {
			return RecoveryArchive{}, ErrUnavailable
		}
		if _, e = s.open(*r, v.Ciphertext); e != nil {
			return RecoveryArchive{}, e
		}
		a.Records = append(a.Records, v)
	}
	if rows.Err() != nil {
		return RecoveryArchive{}, ErrUnavailable
	}
	return a, nil
}
func (s *SQLStore) CaptureHeld(ctx context.Context) (RecoveryArchive, error) {
	tx, e := s.ownerRecoveryTX(ctx)
	if e != nil {
		return RecoveryArchive{}, e
	}
	defer tx.Rollback()
	return s.captureTX(ctx, tx)
}

// RecoveryTrust reads an authenticated trust snapshot from the protected
// archive, without accepting a sender-supplied replacement or missing history.
func (s *SQLStore) RecoveryTrust(a RecoveryArchive, key string) ([]byte, error) {
	if a.Contract != "cvera.mcp03.encrypted-recovery.v1" || a.EpochSHA256 != recoveryHash([]byte(s.epoch)) {
		return nil, ErrUnavailable
	}
	var out []byte
	for _, v := range a.Records {
		if v.Record.Kind != "trust" {
			continue
		}
		// Governed pin transitions retain predecessor records as inactive
		// history. Authenticate them, but never use them as a current pin.
		if !v.Record.Active || reviewerTrustRecord(v.Record) {
			if _, e := s.open(v.Record, v.Ciphertext); e != nil {
				return nil, e
			}
			continue
		}
		if out != nil || v.Record.Key != key {
			return nil, ErrConflict
		}
		r, e := s.open(v.Record, v.Ciphertext)
		if e != nil {
			return nil, e
		}
		out = r.Value
	}
	if len(out) == 0 {
		return nil, ErrConflict
	}
	return out, nil
}

// RecoverHeld re-encrypts this namespace only, preserving receipt contents and
// expiries while invalidating every old grant/challenge/integration. It never
// enables service readiness. An uncertain commit reconciles against the exact
// protected archive and replacement trust checkpoint, without resetting state.
func (s *SQLStore) RecoverHeld(ctx context.Context, next *SQLStore, archive RecoveryArchive, trustKey string, snapshot []byte, reconcileOnly bool) (string, error) {
	if next == nil || next.db != s.db || s.epoch == next.epoch || len(trustKey) != 43 || !identifier.MatchString(trustKey) || len(snapshot) == 0 || len(snapshot) > 2<<20 || !json.Valid(snapshot) || archive.Contract != "cvera.mcp03.encrypted-recovery.v1" || archive.EpochSHA256 != recoveryHash([]byte(s.epoch)) || len(archive.Records) == 0 || len(archive.Records) > 100000 {
		return "", ErrUnavailable
	}
	b, _ := json.Marshal(archive)
	ref := "mcp03-recovery/" + recoveryHash(b) + "/" + recoveryHash(snapshot)
	tx, e := s.ownerRecoveryTX(ctx)
	if e != nil {
		return "", e
	}
	defer tx.Rollback()
	var epoch, installedRef string
	if tx.QueryRowContext(ctx, `SELECT recovery_epoch,install_ref FROM public.connector_control WHERE singleton`).Scan(&epoch, &installedRef) != nil {
		return "", ErrUnavailable
	}
	reconcile := epoch == next.epoch && installedRef == ref
	if reconcileOnly && !reconcile {
		return "", ErrConflict
	}
	if epoch != s.epoch && !reconcile {
		return "", ErrConflict
	}
	if !reconcile {
		actual, e := s.captureTX(ctx, tx)
		if e != nil {
			return "", e
		}
		raw, _ := json.Marshal(actual)
		if !bytes.Equal(raw, b) {
			return "", ErrConflict
		}
	}
	seen := map[string]bool{}
	current := map[string]SealedRecord{}
	if reconcile {
		a, e := next.captureTX(ctx, tx)
		if e != nil {
			return "", e
		}
		for _, v := range a.Records {
			current[v.Record.Kind+"\x00"+v.Record.Key] = v
		}
	}
	var batch []SealedRecord
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		args := make([]any, 0, len(batch)*5)
		parts := make([]string, 0, len(batch))
		for _, v := range batch {
			i := len(args)
			parts = append(parts, fmt.Sprintf("($%d::text,$%d::text,$%d::boolean,$%d::bigint,$%d::bytea)", i+1, i+2, i+3, i+4, i+5))
			args = append(args, v.Record.Kind, v.Record.Key, v.Record.Active, v.Record.Revision, v.Ciphertext)
		}
		result, e := tx.ExecContext(ctx, `UPDATE public.connector_records AS r SET active=v.active,payload_revision=v.revision,payload=v.payload FROM (VALUES `+strings.Join(parts, ",")+`) AS v(kind,key,active,revision,payload) WHERE r.kind=v.kind AND r.record_key=v.key`, args...)
		if e != nil {
			return ErrUnavailable
		}
		n, e := result.RowsAffected()
		if e != nil || n != int64(len(batch)) {
			return ErrConflict
		}
		batch = nil
		return nil
	}
	foundTrust := false
	total := 0
	for _, v := range archive.Records {
		r, e := s.open(v.Record, v.Ciphertext)
		if e != nil || len(v.Record.Value) != 0 || r.Revision >= 9007199254740991 {
			return "", ErrUnavailable
		}
		id := r.Kind + "\x00" + r.Key
		if seen[id] {
			return "", ErrConflict
		}
		seen[id] = true
		if r.Kind == "trust" && r.Active && !reviewerTrustRecord(r) {
			if foundTrust || r.Key != trustKey || !r.Active {
				return "", ErrConflict
			}
			foundTrust = true
			r.Value = snapshot
		} else if r.Kind != "receipt" {
			r.Active = false
		}
		r.Revision++
		nonce := make([]byte, next.aead.NonceSize())
		if _, e = io.ReadFull(rand.Reader, nonce); e != nil {
			return "", ErrUnavailable
		}
		sealed := next.aead.Seal(nonce, nonce, r.Value, next.aad(r))
		total += len(sealed)
		if total > 268435456 {
			return "", ErrUnavailable
		}
		if reconcile {
			v, ok := current[id]
			if !ok {
				return "", ErrConflict
			}
			got, e := next.open(v.Record, v.Ciphertext)
			if e != nil || got.Subject != r.Subject || got.RequestID != r.RequestID || !got.Expires.Equal(r.Expires) || got.Active != r.Active || got.Revision != r.Revision || !bytes.Equal(got.Value, r.Value) {
				return "", ErrConflict
			}
		} else {
			batch = append(batch, SealedRecord{Record: r, Ciphertext: sealed})
			if len(batch) >= 32 || len(sealed) > 1<<20 {
				if e = flush(); e != nil {
					return "", e
				}
			}
		}
	}
	if !foundTrust {
		return "", ErrConflict
	}
	if e = flush(); e != nil {
		return "", e
	}
	var count int
	var rowLimit int
	var byteLimit int64
	if tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM public.connector_records),row_limit,byte_limit FROM public.connector_control WHERE singleton`).Scan(&count, &rowLimit, &byteLimit) != nil || count != len(archive.Records) || count > rowLimit || int64(total) > byteLimit {
		return "", ErrConflict
	}
	if reconcile {
		return "RECONCILED_HELD", nil
	}
	if _, e = tx.ExecContext(ctx, `UPDATE public.connector_control SET recovery_epoch=$1,install_ref=$2,enabled=false,genuine_ready=false,readiness_ref='' WHERE singleton`, next.epoch, ref); e != nil {
		return "", ErrUnavailable
	}
	if e = tx.Commit(); e != nil {
		return "", ErrUnavailable
	}
	return "RECOVERED_HELD", nil
}
