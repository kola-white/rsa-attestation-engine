// Package connectorstate persists bounded connector state separately from
// issuer/evidence records. Values are authenticated ciphertext, not analytics.
package connectorstate

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"time"
)

var (
	ErrUnavailable = errors.New("connector state unavailable")
	ErrNotFound    = errors.New("connector record unavailable")
	ErrConflict    = errors.New("connector operation conflict")
)

var identifier = regexp.MustCompile(`^[A-Za-z0-9_.:/=-]{1,256}$`)

// ReviewerSamplePrefix is a storage partition, never issuer or account authority.
// Public genuine trust profile keys are unprefixed 43-character references.
const ReviewerSamplePrefix = "review-sample/"

// Record metadata contains only opaque IDs. No claims, evidence, tokens, names
// or contact details belong in keys, subjects or request IDs.
type Record struct {
	Kind      string
	Key       string
	Subject   string
	RequestID string
	Expires   time.Time
	Value     []byte
	Active    bool
	Revision  int64
}

type Store interface {
	Get(context.Context, string, string) (Record, error)
	Put(context.Context, Record) error
	Invalidate(context.Context, string, string) error
	Delete(context.Context, string, string) error
	RevokeRequest(context.Context, string) error
	Connections(context.Context, string) ([]Record, error)
	Disconnect(context.Context, string, string) error
	Begin(context.Context) (context.Context, error)
	Commit(context.Context) error
	Rollback(context.Context) error
}

type txKey struct{ store *SQLStore }
type SQLStore struct {
	db    *sql.DB
	aead  cipher.AEAD
	epoch string
}

// NewSQL never initializes or repairs missing state. Epoch and enabled control
// must be established by a separate owner migration/activation operation.
func NewSQL(db *sql.DB, key []byte, epoch string) (*SQLStore, error) {
	if db == nil || len(key) != 32 || !identifier.MatchString(epoch) {
		return nil, ErrUnavailable
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrUnavailable
	}
	a, err := cipher.NewGCM(b)
	if err != nil {
		return nil, ErrUnavailable
	}
	return &SQLStore{db: db, aead: a, epoch: epoch}, nil
}

type querier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func (s *SQLStore) query(ctx context.Context) querier {
	if tx, ok := ctx.Value(txKey{s}).(*sql.Tx); ok {
		return tx
	}
	return s.db
}

// QueryRowContext lets the existing identity bridge reuse the reserved state
// transaction. Only constant, parameterized account lookups use this boundary.
// Taking another pool connection while holding the writer lock can otherwise
// starve a four-connection pool behind concurrent waiting writers.
func (s *SQLStore) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return s.query(ctx).QueryRowContext(ctx, query, args...)
}

// Ready uses the same transaction when supplied, so owner readiness withdrawal
// and a final acceptance serialize through the protected control-row lock.
func (s *SQLStore) Ready(ctx context.Context, mode string) bool {
	if mode != "SYNTHETIC" && mode != "GENUINE" {
		return false
	}
	var ready bool
	return s.query(ctx).QueryRowContext(ctx, `SELECT public.connector_state_ready($1,$2)`, s.epoch, mode).Scan(&ready) == nil && ready
}

func (s *SQLStore) Prune(ctx context.Context) (int64, error) {
	var count int64
	if s.query(ctx).QueryRowContext(ctx, `SELECT public.connector_state_prune($1)`, s.epoch).Scan(&count) != nil {
		return 0, ErrUnavailable
	}
	return count, nil
}
func (s *SQLStore) aad(r Record) []byte {
	return []byte("cvera.mcp03.state.v1\x00" + s.epoch + "\x00" + r.Kind + "\x00" + r.Key + "\x00" + r.Subject + "\x00" + r.RequestID + "\x00" + r.Expires.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano) + "\x00" + strconv.FormatInt(r.Revision, 10))
}
func valid(kind, key string) bool { return identifier.MatchString(kind) && identifier.MatchString(key) }

func (s *SQLStore) Get(ctx context.Context, kind, key string) (Record, error) {
	if !valid(kind, key) {
		return Record{}, ErrNotFound
	}
	var r Record
	var sealed []byte
	err := s.query(ctx).QueryRowContext(ctx, `SELECT subject,request_id,expires_at,active,payload,payload_revision FROM public.connector_state_get($1,$2,$3)`, s.epoch, kind, key).Scan(&r.Subject, &r.RequestID, &r.Expires, &r.Active, &sealed, &r.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	if err != nil {
		return r, ErrUnavailable
	}
	r.Kind = kind
	r.Key = key
	return s.open(r, sealed)
}
func (s *SQLStore) open(r Record, sealed []byte) (Record, error) {
	if len(sealed) < s.aead.NonceSize()+s.aead.Overhead() || len(sealed) > 3<<20 {
		return r, ErrUnavailable
	}
	value, err := s.aead.Open(nil, sealed[:s.aead.NonceSize()], sealed[s.aead.NonceSize():], s.aad(r))
	if err != nil {
		return Record{}, ErrUnavailable
	}
	r.Value = value
	return r, nil
}
func (s *SQLStore) Connections(ctx context.Context, account string) ([]Record, error) {
	if !identifier.MatchString(account) {
		return nil, ErrUnavailable
	}
	rows, e := s.query(ctx).QueryContext(ctx, `SELECT record_key,subject,request_id,expires_at,active,payload,payload_revision FROM public.connector_state_connections($1,$2)`, s.epoch, account)
	if e != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	out := make([]Record, 0, 8)
	for rows.Next() {
		var r Record
		var sealed []byte
		r.Kind = "integration"
		if rows.Scan(&r.Key, &r.Subject, &r.RequestID, &r.Expires, &r.Active, &sealed, &r.Revision) != nil || r.Subject != account || len(out) >= 8 {
			return nil, ErrUnavailable
		}
		r, e = s.open(r, sealed)
		if e != nil {
			return nil, e
		}
		out = append(out, r)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return out, nil
}
func (s *SQLStore) Disconnect(ctx context.Context, tenant, account string) error {
	if !identifier.MatchString(tenant) || !identifier.MatchString(account) {
		return ErrUnavailable
	}
	var changed bool
	if s.query(ctx).QueryRowContext(ctx, `SELECT public.connector_state_disconnect($1,$2,$3)`, s.epoch, tenant, account).Scan(&changed) != nil {
		return ErrUnavailable
	}
	if !changed {
		return ErrNotFound
	}
	return nil
}
func (s *SQLStore) Put(ctx context.Context, r Record) error {
	if !valid(r.Kind, r.Key) || len(r.Value) == 0 || len(r.Value) > 2<<20 || (r.Subject != "" && !identifier.MatchString(r.Subject)) || (r.RequestID != "" && !identifier.MatchString(r.RequestID)) || r.Expires.IsZero() || r.Revision < 0 || r.Revision >= 1<<53 {
		return ErrUnavailable
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return ErrUnavailable
	}
	r.Expires = r.Expires.UTC().Truncate(time.Microsecond)
	expected := r.Revision
	r.Revision++
	sealed := s.aead.Seal(nonce, nonce, r.Value, s.aad(r))
	_, err := s.query(ctx).ExecContext(ctx, `SELECT public.connector_state_put($1,$2,$3,$4,$5,$6,$7,$8,$9)`, s.epoch, r.Kind, r.Key, r.Subject, r.RequestID, r.Expires, r.Active, sealed, expected)
	if err != nil {
		var state interface{ SQLState() string }
		if errors.As(err, &state) && state.SQLState() == "40001" {
			return ErrConflict
		}
		return ErrUnavailable
	}
	return nil
}
func (s *SQLStore) Invalidate(ctx context.Context, kind, key string) error {
	if !valid(kind, key) {
		return ErrNotFound
	}
	var changed bool
	err := s.query(ctx).QueryRowContext(ctx, `SELECT public.connector_state_invalidate($1,$2,$3)`, s.epoch, kind, key).Scan(&changed)
	if err != nil {
		return ErrUnavailable
	}
	if !changed {
		return ErrConflict
	}
	return nil
}
func (s *SQLStore) Delete(ctx context.Context, kind, key string) error {
	if !valid(kind, key) {
		return ErrNotFound
	}
	_, err := s.query(ctx).ExecContext(ctx, `SELECT public.connector_state_delete($1,$2,$3)`, s.epoch, kind, key)
	if err != nil {
		return ErrUnavailable
	}
	return nil
}
func (s *SQLStore) RevokeRequest(ctx context.Context, id string) error {
	if !identifier.MatchString(id) {
		return ErrUnavailable
	}
	_, err := s.query(ctx).ExecContext(ctx, `SELECT public.connector_state_revoke($1,$2)`, s.epoch, id)
	if err != nil {
		return ErrUnavailable
	}
	return nil
}
func (s *SQLStore) Begin(ctx context.Context) (context.Context, error) {
	if _, ok := ctx.Value(txKey{s}).(*sql.Tx); ok {
		return nil, ErrConflict
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, ErrUnavailable
	}
	if _, err = tx.ExecContext(ctx, `SET LOCAL statement_timeout='10s';SET LOCAL lock_timeout='3s'`); err != nil {
		tx.Rollback()
		return nil, ErrUnavailable
	}
	if _, err = tx.ExecContext(ctx, `SELECT public.connector_state_lock($1)`, s.epoch); err != nil {
		tx.Rollback()
		return nil, ErrUnavailable
	}
	return context.WithValue(ctx, txKey{s}, tx), nil
}
func (s *SQLStore) Commit(ctx context.Context) error {
	tx, ok := ctx.Value(txKey{s}).(*sql.Tx)
	if !ok {
		return ErrUnavailable
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("%w: commit outcome uncertain; reconcile durable operation", ErrUnavailable)
	}
	return nil
}
func (s *SQLStore) Rollback(ctx context.Context) error {
	tx, ok := ctx.Value(txKey{s}).(*sql.Tx)
	if !ok {
		return ErrUnavailable
	}
	err := tx.Rollback()
	if err != nil && !errors.Is(err, sql.ErrTxDone) {
		return ErrUnavailable
	}
	return nil
}

func Encode(v any) ([]byte, error) {
	b, e := json.Marshal(v)
	if e != nil {
		return nil, ErrUnavailable
	}
	return b, nil
}
