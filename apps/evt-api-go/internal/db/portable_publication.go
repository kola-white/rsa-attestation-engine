package db

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	pub "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portablepublication"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
)

// PublicationIntent contains authenticated public artifacts, not private
// evidence. It is nevertheless an operational record, never a tool response.
// PreparePublication commits these exact bytes before any distribution attempt.
type PublicationIntent struct {
	Version           int64      `json:"version"`
	ConfigID          string     `json:"config_id"`
	SourceRevision    int64      `json:"source_revision"`
	AuthorityPosition int64      `json:"authority_position"`
	StatusIndexFloor  int64      `json:"status_index_floor"`
	CapturedAt        time.Time  `json:"captured_at"`
	ExpiresAt         time.Time  `json:"expires_at"`
	TrustJWS          string     `json:"trust_jws"`
	StatusJWS         string     `json:"status_jws"`
	TrustSHA256       string     `json:"trust_sha256"`
	StatusSHA256      string     `json:"status_sha256"`
	AttemptedAt       *time.Time `json:"attempted_at"`
	PublishedAt       *time.Time `json:"published_at"`
}

var ErrPublicationState = errors.New("portable_publication_state_unavailable")

type publicationTransactions interface {
	BeginTx(context.Context, pgx.TxOptions) (pgx.Tx, error)
}

func publicationTx(ctx context.Context, b publicationTransactions, fn func(pgx.Tx) error) error {
	tx, err := b.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err = pinIssuanceSchema(ctx, tx); err != nil {
		return err
	}
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// PublicationSession owns one database connection and a session advisory lease
// across intent preparation, commit, distribution and confirmation. This works
// with a one-connection publisher pool; it never nests pool acquisitions. The
// lease is released by PostgreSQL if the process/connection dies. A failed unlock
// closes the connection instead of returning a locked session to the pool.
type PublicationSession struct{ connection *pgxpool.Conn }

func (d *DB) WithPublicationLease(ctx context.Context, fn func(*PublicationSession) error) error {
	if d == nil || d.Pool == nil || fn == nil {
		return ErrPublicationState
	}
	c, err := d.Pool.Acquire(ctx)
	if err != nil {
		return ErrPublicationState
	}
	defer c.Release()
	var locked bool
	if err = c.QueryRow(ctx, `SELECT pg_try_advisory_lock(hashtextextended(current_database()||'.cvera-portable-distributor',0))`).Scan(&locked); err != nil || !locked {
		return ErrPublicationState
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		var unlocked bool
		if err := c.QueryRow(cleanup, `SELECT pg_advisory_unlock(hashtextextended(current_database()||'.cvera-portable-distributor',0))`).Scan(&unlocked); err != nil || !unlocked {
			_ = c.Conn().Close(cleanup)
		}
	}()
	return fn(&PublicationSession{connection: c})
}

// PreparePublication uses the same bounded authority journal as issuance. Source
// locks cover allocation/revocation and authority changes until the signed intent
// commits. A failed/ambiguous commit must be reconciled with PendingPublication;
// callers must never assume that a returned error means no intent was committed.
func (d *DB) PreparePublication(ctx context.Context, signer pub.MaterialSigner) (PublicationIntent, error) {
	if d == nil || d.Pool == nil {
		return PublicationIntent{}, ErrPublicationState
	}
	return preparePublication(ctx, d.Pool, signer)
}
func (s *PublicationSession) Prepare(ctx context.Context, signer pub.MaterialSigner) (PublicationIntent, error) {
	return preparePublication(ctx, s.connection, signer)
}
func preparePublication(ctx context.Context, b publicationTransactions, signer pub.MaterialSigner) (PublicationIntent, error) {
	var result PublicationIntent
	err := publicationTx(ctx, b, func(tx pgx.Tx) error {
		var raw []byte
		if err := tx.QueryRow(ctx, `SELECT portable_publication_source()`).Scan(&raw); err != nil {
			return err
		}
		var source struct {
			ConfigID                                  string
			Config                                    pub.Config
			Root                                      wireKey
			Keys                                      []wireKey
			Slots                                     []pub.StatusSlot
			Version, SourceRevision, StatusIndexFloor int64
		}
		if err := json.Unmarshal(raw, &source); err != nil {
			return err
		}
		snapshot := pub.Snapshot{Version: source.Version, Slots: source.Slots}
		var err error
		if snapshot.Root, err = parseBoundKey(source.Root); err != nil {
			return err
		}
		for _, k := range source.Keys {
			key, err := parseBoundKey(k)
			if err != nil {
				return err
			}
			snapshot.Keys = append(snapshot.Keys, key)
		}
		if snapshot.Authority, err = LoadBoundedAuthoritySnapshot(ctx, tx); err != nil {
			return err
		}
		// Obtain the trusted database clock only after both source boundaries lock.
		if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&snapshot.ObservedAt); err != nil {
			return err
		}
		packet, err := pub.Sign(ctx, source.Config, snapshot, signer)
		if err != nil {
			return err
		}
		expires := snapshot.ObservedAt.Unix() + 1800
		if expires > snapshot.Root.ValidUntil.Unix() {
			expires = snapshot.Root.ValidUntil.Unix()
		}
		result = PublicationIntent{Version: source.Version, ConfigID: source.ConfigID,
			SourceRevision: source.SourceRevision, AuthorityPosition: snapshot.Authority.RecordingPosition,
			StatusIndexFloor: source.StatusIndexFloor, CapturedAt: snapshot.ObservedAt,
			ExpiresAt: time.Unix(expires, 0).UTC(), TrustJWS: packet.Trust.JWS, StatusJWS: packet.Status.JWS}
		th, sh := sha256.Sum256([]byte(result.TrustJWS)), sha256.Sum256([]byte(result.StatusJWS))
		result.TrustSHA256, result.StatusSHA256 = hex.EncodeToString(th[:]), hex.EncodeToString(sh[:])
		_, err = tx.Exec(ctx, `SELECT prepare_portable_publication($1,$2,$3,$4,$5,$6,$7,$8,$9)`, result.Version, result.ConfigID, result.SourceRevision, result.AuthorityPosition, result.StatusIndexFloor, result.CapturedAt, result.ExpiresAt, result.TrustJWS, result.StatusJWS)
		return err
	})
	if err != nil {
		return PublicationIntent{}, ErrPublicationState
	}
	return result, nil
}

func (d *DB) PendingPublication(ctx context.Context) (*PublicationIntent, error) {
	if d == nil || d.Pool == nil {
		return nil, ErrPublicationState
	}
	return pendingPublication(ctx, d.Pool)
}
func (s *PublicationSession) Pending(ctx context.Context) (*PublicationIntent, error) {
	return pendingPublication(ctx, s.connection)
}
func pendingPublication(ctx context.Context, b publicationTransactions) (*PublicationIntent, error) {
	var raw []byte
	if err := publicationTx(ctx, b, func(tx pgx.Tx) error { return tx.QueryRow(ctx, `SELECT pending_portable_publication()`).Scan(&raw) }); err != nil {
		return nil, ErrPublicationState
	}
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var result PublicationIntent
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, ErrPublicationState
	}
	return &result, nil
}

// Attempt must commit before the first external write. Confirmation follows
// authenticated read-back of all committed public artifacts and latest pointer.
func (d *DB) AttemptPublication(ctx context.Context, version int64) error {
	if d == nil || d.Pool == nil {
		return ErrPublicationState
	}
	return attemptPublication(ctx, d.Pool, version)
}
func (s *PublicationSession) Attempt(ctx context.Context, v int64) error {
	return attemptPublication(ctx, s.connection, v)
}
func attemptPublication(ctx context.Context, b publicationTransactions, v int64) error {
	if err := publicationTx(ctx, b, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT attempt_portable_publication($1)`, v)
		return err
	}); err != nil {
		return ErrPublicationState
	}
	return nil
}
func (d *DB) ConfirmPublication(ctx context.Context, intent PublicationIntent) error {
	if d == nil || d.Pool == nil {
		return ErrPublicationState
	}
	return confirmPublication(ctx, d.Pool, intent)
}
func (s *PublicationSession) Confirm(ctx context.Context, i PublicationIntent) error {
	return confirmPublication(ctx, s.connection, i)
}
func confirmPublication(ctx context.Context, b publicationTransactions, i PublicationIntent) error {
	if err := publicationTx(ctx, b, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT confirm_portable_publication($1,$2,$3)`, i.Version, i.TrustSHA256, i.StatusSHA256)
		return err
	}); err != nil {
		return ErrPublicationState
	}
	return nil
}

// PublishPortable is a bounded operational action, not an HTTP endpoint. The
// trusted publicBase must name exactly the operator-approved scope; no URI from
// a credential or request determines storage or retrieval. At most one stale
// ambiguous intent is reconciled before generating a fresh snapshot.
func (d *DB) PublishPortable(ctx context.Context, signer pub.MaterialSigner, store pub.ObjectStore, prefix, publicBase string) (int64, error) {
	return d.PublishPortableWithPredecessor(ctx, signer, store, prefix, publicBase, nil)
}

// PublishPortableWithPredecessor is the same journaled transaction and lease.
// Only the operator publisher supplies protected, exact predecessor material.
// No root is derived from an origin, presentation or untrusted request.
func (d *DB) PublishPortableWithPredecessor(ctx context.Context, signer pub.MaterialSigner, store pub.ObjectStore, prefix, publicBase string, previous *pub.Predecessor) (int64, error) {
	var version int64
	if publicBase == "" || strings.HasSuffix(publicBase, "/") {
		return 0, ErrPublicationState
	}
	err := d.WithPublicationLease(ctx, func(session *PublicationSession) error {
		for n := 0; n < 2; n++ {
			pending, err := session.Pending(ctx)
			if err != nil {
				return err
			}
			if pending == nil {
				i, e := session.Prepare(ctx, signer)
				if e != nil {
					return e
				}
				pending = &i
			}
			var raw []byte
			if err = publicationTx(ctx, session.connection, func(tx pgx.Tx) error {
				return tx.QueryRow(ctx, `SELECT portable_publication_destination($1)`, pending.Version).Scan(&raw)
			}); err != nil {
				return ErrPublicationState
			}
			var destination struct {
				Now    time.Time
				Config pub.Config
				Root   wireKey
			}
			if json.Unmarshal(raw, &destination) != nil || destination.Now.IsZero() || destination.Config.TrustURI != publicBase+"/trust.jwt" || destination.Config.StatusURI != publicBase+"/status.jwt" {
				return ErrPublicationState
			}
			root, err := parseBoundKey(destination.Root)
			if err != nil {
				return ErrPublicationState
			}
			anchor, err := pub.Anchor(root)
			if err != nil {
				return ErrPublicationState
			}
			policy := pt.Policy{Now: destination.Now.Unix(), Issuer: root.Issuer, TrustURI: destination.Config.TrustURI, AuthorityMode: "CURRENT", MinTrustVersion: pending.Version, MinStatusVersion: pending.Version}
			packet := pub.Packet{Trust: pt.Artifact{Availability: "AVAILABLE", JWS: pending.TrustJWS}, Status: pt.Artifact{Availability: "AVAILABLE", JWS: pending.StatusJWS}}
			// Validate committed bytes before marking an external attempt. Historical
			// inspection is solely for ambiguity recovery; current success is checked
			// again below and a stale result triggers a new signed source snapshot.
			if _, err = pt.InspectPublication(pending.TrustJWS, pending.StatusJWS, anchor, policy, true); err != nil {
				return ErrPublicationState
			}
			if err = session.Attempt(ctx, pending.Version); err != nil {
				return err
			}
			if previous == nil {
				err = pub.Distribute(ctx, store, prefix, packet, anchor, policy, true)
			} else {
				err = pub.DistributeTransition(ctx, store, prefix, packet, anchor, policy, true, *previous)
			}
			if err != nil {
				return err
			}
			if err = session.Confirm(ctx, *pending); err != nil {
				return err
			}
			version = pending.Version
			if err = session.connection.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&destination.Now); err != nil {
				return ErrPublicationState
			}
			policy.Now = destination.Now.Unix()
			if _, err = pt.InspectPublication(pending.TrustJWS, pending.StatusJWS, anchor, policy, false); err == nil {
				return nil
			}
		}
		return ErrPublicationState
	})
	if err != nil {
		return 0, err
	}
	return version, nil
}
