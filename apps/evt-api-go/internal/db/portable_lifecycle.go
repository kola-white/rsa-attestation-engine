package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/authority"
	ec "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evidencecredential"
	hp "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/holderpresentation"
)

// ErrLifecycleReconcile means COMMIT was attempted without an acknowledged
// outcome. Retain the operation ID and reconcile; never choose a fresh ID or
// release the unacknowledged artifact as a way to recover from this error.
var ErrLifecycleReconcile = errors.New("lifecycle_commit_requires_reconciliation")

// LifecycleOperation names an owner-established, single-operation technical
// mandate. It supplies no claim, authority, consent, time, key or status facts.
// This backend is deliberately absent from HTTP routes and runtime-role grants.
type LifecycleOperation struct {
	ID, GrantID, ParentID, Action, Actor string
}

func (op LifecycleOperation) valid() bool {
	for _, id := range []string{op.ID, op.GrantID, op.ParentID} {
		if parsed, err := uuid.Parse(id); err != nil || parsed == uuid.Nil || parsed.String() != id {
			return false
		}
	}
	return (op.Action == "RENEW" || op.Action == "SUPERSEDE") && strings.TrimSpace(op.Actor) != ""
}

func reconcileLifecycle(ctx context.Context, tx pgx.Tx, op LifecycleOperation) (IssuanceResult, bool, error) {
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT reconcile_portable_lifecycle($1,$2,$3,$4,$5)`, op.ID, op.GrantID, op.ParentID, op.Action, op.Actor).Scan(&raw); err != nil {
		return IssuanceResult{}, false, err
	}
	if len(raw) == 0 || string(raw) == "null" {
		return IssuanceResult{}, false, nil
	}
	var result IssuanceResult
	if err := json.Unmarshal(raw, &result); err != nil || result.CredentialID == "" || result.Credential == "" {
		return IssuanceResult{}, false, ec.ErrUnavailable
	}
	return result, true, nil
}

// ReconcileLifecycle returns exact committed bytes, including an artifact that
// has since expired or been revoked. Retrieval is not a verification decision.
func (e *IssuanceEngine) ReconcileLifecycle(ctx context.Context, op LifecycleOperation) (IssuanceResult, bool, error) {
	if e == nil || e.DB == nil || e.DB.Pool == nil || !op.valid() {
		return IssuanceResult{}, false, ec.ErrUnavailable
	}
	var result IssuanceResult
	var found bool
	err := e.DB.WithTx(ctx, func(tx pgx.Tx) error {
		if err := pinIssuanceSchema(ctx, tx); err != nil {
			return err
		}
		var err error
		result, found, err = reconcileLifecycle(ctx, tx, op)
		return err
	})
	if err != nil {
		return IssuanceResult{}, false, err
	}
	return result, found, nil
}

// ApplyLifecycle signs and commits under the same source locks. A replay with
// the same complete operation identity returns the stored bytes without signing.
// A technical grant does not substitute for original independent adjudication.
func (e *IssuanceEngine) ApplyLifecycle(ctx context.Context, op LifecycleOperation) (IssuanceResult, error) {
	if e == nil || e.DB == nil || e.DB.Pool == nil || e.Signer == nil || !e.RequirePortable || !op.valid() {
		return IssuanceResult{}, ec.ErrUnavailable
	}
	tx, err := e.DB.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return IssuanceResult{}, err
	}
	defer tx.Rollback(ctx)
	if err = pinIssuanceSchema(ctx, tx); err != nil {
		return IssuanceResult{}, err
	}
	// Same-operation retries serialize before checking for an existing receipt.
	// The SQL reconciler takes the identical lock, including after a lost reply.
	if result, found, err := reconcileLifecycle(ctx, tx, op); err != nil {
		return IssuanceResult{}, err
	} else if found {
		if err = tx.Commit(ctx); err != nil {
			return IssuanceResult{}, errors.Join(ErrLifecycleReconcile, err)
		}
		return result, nil
	}
	var raw []byte
	if err = tx.QueryRow(ctx, `SELECT prepare_portable_lifecycle($1,$2,$3,$4,$5,$6)`, op.ID, op.GrantID, op.ParentID, op.Action, op.Actor, e.Signer.KeyID()).Scan(&raw); err != nil {
		return IssuanceResult{}, err
	}
	var wire struct {
		RequiredAuthorizationID string
		ParentDigest            string
		Context                 ec.Commitment
		Snapshot, Manifest      string
		Now, ExpiresAt          time.Time
		Key                     wireKey
		HolderJWK               map[string]any
		Status                  *ec.CredentialStatus
	}
	if err = json.Unmarshal(raw, &wire); err != nil {
		return IssuanceResult{}, err
	}
	parent, err := resolveEvidenceFacts(ctx, tx, wire.ParentDigest)
	if err != nil {
		return IssuanceResult{}, err
	}
	selected, err := authority.SelectAuthorization(parent.Authority, wire.RequiredAuthorizationID)
	if err != nil {
		return IssuanceResult{}, ec.ErrIneligible
	}
	key, err := parseBoundKey(wire.Key)
	if err != nil {
		return IssuanceResult{}, err
	}
	holder, err := hp.ParseHolderJWK(wire.HolderJWK)
	if err != nil {
		return IssuanceResult{}, err
	}
	employment, err := employmentFromSnapshot(wire.Snapshot, wire.Context.EmployerID, wire.Context.SubjectID)
	if err != nil {
		return IssuanceResult{}, err
	}
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&wire.Now); err != nil {
		return IssuanceResult{}, err
	}
	prepared := ec.Prepared{Context: wire.Context, Snapshot: wire.Snapshot, Manifest: wire.Manifest,
		Employment: employment, Authority: selected, Key: key, Now: wire.Now,
		ExpiresAt: wire.ExpiresAt, HolderPublicKey: holder, Status: wire.Status}
	claims, artifact, err := ec.RenewLocked(ctx, prepared, parent, op.Action, e.Signer)
	if err != nil {
		return IssuanceResult{}, err
	}
	// Validate the actual signer output before storing an immutable receipt.
	// The parent's signature is resolved from its committed digest and issuer key;
	// its current expiration is intentionally not a renewal prerequisite.
	var signed ec.Claims
	parsed, err := jwt.ParseWithClaims(strings.TrimSuffix(artifact, "~"), &signed, func(t *jwt.Token) (any, error) {
		if t.Header["kid"] != key.KID || t.Header["typ"] != "dc+sd-jwt" {
			return nil, ec.ErrIneligible
		}
		return key.PublicKey, nil
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithoutClaimsValidation())
	encoded, encodeErr := json.Marshal(claims)
	actual, actualErr := json.Marshal(signed)
	if err != nil || parsed == nil || !parsed.Valid || encodeErr != nil || actualErr != nil || string(actual) != string(encoded) || !strings.HasSuffix(artifact, "~") || strings.Count(artifact, "~") != 1 {
		return IssuanceResult{}, ec.ErrIneligible
	}
	var after time.Time
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&after); err != nil {
		return IssuanceResult{}, err
	}
	decision, err := ec.AuthorityAt(ctx, selected, wire.Context.EmployerID, after)
	if err != nil || decision.Decision != authority.AuthorityAuthorized || !claims.ExpiresAt.After(after) || !after.Before(key.ValidUntil) {
		return IssuanceResult{}, ec.ErrIneligible
	}
	if _, err = tx.Exec(ctx, `SELECT commit_portable_lifecycle($1,$2,$3,$4,$5,$6,$7,$8::jsonb)`, op.ID, op.GrantID, op.ParentID, op.Action, op.Actor, e.Signer.KeyID(), artifact, string(encoded)); err != nil {
		return IssuanceResult{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return IssuanceResult{}, errors.Join(ErrLifecycleReconcile, err)
	}
	return IssuanceResult{CredentialID: claims.ID, Credential: artifact, MediaType: "application/dc+sd-jwt", Policy: ec.Policy, ScanPolicy: ec.ManualPolicy}, nil
}
