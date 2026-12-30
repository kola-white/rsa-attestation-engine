// Package reviewersample provides a strictly synthetic reviewer participant.
// It reuses native trust/verification and cannot install genuine authority.
package reviewersample

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"time"

	cs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorstate"
)

var generationPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

// ScopedStore exposes only the sample workflow kinds. Its separate inner cipher
// protects sample data under its own key; base retains the existing DB epoch,
// transaction, quota, revision and outer-storage encryption guarantees.
// The same base object preserves reserved transaction/pool semantics.
type ScopedStore struct {
	base   cs.Store
	prefix string
	aead   cipher.AEAD
}

func NewScopedStore(base cs.Store, generation string, key []byte) (*ScopedStore, error) {
	if base == nil || !generationPattern.MatchString(generation) || len(key) != 32 {
		return nil, cs.ErrUnavailable
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, cs.ErrUnavailable
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, cs.ErrUnavailable
	}
	return &ScopedStore{base: base, prefix: cs.ReviewerSamplePrefix + generation + "/", aead: aead}, nil
}
func sampleKind(kind string) bool {
	switch kind {
	case "transaction", "holder_transfer", "presentation", "receipt", "trust":
		return true
	}
	return false
}
func (s *ScopedStore) field(value string) string {
	if value == "" {
		return ""
	}
	return s.prefix + value
}
func (s *ScopedStore) strip(value string) (string, bool) {
	if value == "" {
		return "", true
	}
	if !strings.HasPrefix(value, s.prefix) {
		return "", false
	}
	return strings.TrimPrefix(value, s.prefix), true
}
func (s *ScopedStore) aad(r cs.Record) []byte {
	b, _ := json.Marshal([]any{"cvera.review-sample.state.v1", s.prefix, r.Kind, r.Key, r.Subject, r.RequestID, r.Expires.UTC().Format(time.RFC3339Nano), r.Revision})
	return b
}
func (s *ScopedStore) Get(ctx context.Context, kind, key string) (cs.Record, error) {
	if !sampleKind(kind) || key == "" || len(key) > 160 {
		return cs.Record{}, cs.ErrUnavailable
	}
	r, err := s.base.Get(ctx, kind, s.prefix+key)
	if err != nil {
		return cs.Record{}, err
	}
	if r.Key != s.prefix+key || r.Kind != kind || len(r.Value) < s.aead.NonceSize()+s.aead.Overhead() {
		return cs.Record{}, cs.ErrUnavailable
	}
	raw, err := s.aead.Open(nil, r.Value[:s.aead.NonceSize()], r.Value[s.aead.NonceSize():], s.aad(r))
	if err != nil {
		return cs.Record{}, cs.ErrUnavailable
	}
	subject, ok := s.strip(r.Subject)
	if !ok {
		return cs.Record{}, cs.ErrUnavailable
	}
	request, ok := s.strip(r.RequestID)
	if !ok {
		return cs.Record{}, cs.ErrUnavailable
	}
	r.Key = key
	r.Subject = subject
	r.RequestID = request
	r.Value = raw
	return r, nil
}
func (s *ScopedStore) Put(ctx context.Context, r cs.Record) error {
	if !sampleKind(r.Kind) || r.Key == "" || len(r.Key) > 160 || len(r.Subject) > 160 || len(r.RequestID) > 160 || len(r.Value) == 0 || len(r.Value) > 1<<20 || r.Revision < 0 {
		return cs.ErrUnavailable
	}
	r.Key = s.prefix + r.Key
	r.Subject = s.field(r.Subject)
	r.RequestID = s.field(r.RequestID)
	r.Expires = r.Expires.UTC().Truncate(time.Microsecond)
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return cs.ErrUnavailable
	}
	next := r
	next.Revision++
	r.Value = s.aead.Seal(nonce, nonce, r.Value, s.aad(next))
	return s.base.Put(ctx, r)
}
func (s *ScopedStore) Invalidate(ctx context.Context, kind, key string) error {
	if !sampleKind(kind) || key == "" || len(key) > 160 {
		return cs.ErrUnavailable
	}
	return s.base.Invalidate(ctx, kind, s.prefix+key)
}
func (s *ScopedStore) Delete(ctx context.Context, kind, key string) error {
	if (kind != "presentation" && kind != "receipt") || key == "" || len(key) > 160 {
		return cs.ErrUnavailable
	}
	return s.base.Delete(ctx, kind, s.prefix+key)
}

// Sample authority cannot read or manage any OAuth/grant/connection namespace.
func (s *ScopedStore) RevokeRequest(context.Context, string) error { return cs.ErrUnavailable }
func (s *ScopedStore) Connections(context.Context, string) ([]cs.Record, error) {
	return nil, cs.ErrUnavailable
}
func (s *ScopedStore) Disconnect(context.Context, string, string) error   { return cs.ErrUnavailable }
func (s *ScopedStore) Begin(ctx context.Context) (context.Context, error) { return s.base.Begin(ctx) }
func (s *ScopedStore) Commit(ctx context.Context) error                   { return s.base.Commit(ctx) }
func (s *ScopedStore) Rollback(ctx context.Context) error                 { return s.base.Rollback(ctx) }

// SyntheticScope is a capability marker for the private sample holder only.
func (s *ScopedStore) SyntheticScope() string { return s.prefix }
