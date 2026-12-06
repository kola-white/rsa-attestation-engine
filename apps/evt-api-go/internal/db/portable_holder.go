package db

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
	ec "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evidencecredential"
	hp "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/holderpresentation"
)

type HolderChallenge struct {
	ID        string    `json:"challengeId"`
	Nonce     string    `json:"nonce"`
	Issuer    string    `json:"issuer"`
	ExpiresAt time.Time `json:"expiresAt"`
}

func (e *IssuanceEngine) HolderChallenge(ctx context.Context, principal, request string) (HolderChallenge, error) {
	if e == nil || e.DB == nil || e.DB.Pool == nil {
		return HolderChallenge{}, ec.ErrUnavailable
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return HolderChallenge{}, ec.ErrUnavailable
	}
	var result HolderChallenge
	err := e.DB.WithTx(ctx, func(tx pgx.Tx) error {
		if err := pinIssuanceSchema(ctx, tx); err != nil {
			return err
		}
		var raw []byte
		if err := tx.QueryRow(ctx, `SELECT new_portable_holder_challenge($1,$2,$3)`, principal, request, base64.RawURLEncoding.EncodeToString(nonce)).Scan(&raw); err != nil {
			return err
		}
		return json.Unmarshal(raw, &result)
	})
	return result, err
}

// ConfirmHolder verifies the existing proof profile while holding the request and
// challenge locks. Proof consumption and the immutable key binding commit
// together; no key or proof bytes are logged or returned.
func (e *IssuanceEngine) ConfirmHolder(ctx context.Context, principal, request, challenge string, publicJWK map[string]any, proof string) error {
	if e == nil || e.DB == nil || e.DB.Pool == nil {
		return ec.ErrUnavailable
	}
	key, err := hp.ParseHolderJWK(publicJWK)
	if err != nil || key.N.BitLen() > 8192 || len(proof) > 16<<10 {
		return ec.ErrIneligible
	}
	return e.DB.WithTx(ctx, func(tx pgx.Tx) error {
		if err := pinIssuanceSchema(ctx, tx); err != nil {
			return err
		}
		var raw []byte
		if err := tx.QueryRow(ctx, `SELECT read_portable_holder_challenge($1,$2,$3)`, principal, request, challenge).Scan(&raw); err != nil {
			return err
		}
		var c struct {
			Nonce     string    `json:"nonce"`
			Now       time.Time `json:"now"`
			ExpiresAt time.Time `json:"expiresAt"`
		}
		if json.Unmarshal(raw, &c) != nil {
			return ec.ErrUnavailable
		}
		if hp.ValidateIssuanceProof(key, proof, ec.Issuer, c.Nonce, c.Now.Unix(), c.ExpiresAt.Unix()) != nil {
			return ec.ErrIneligible
		}
		jwk, err := json.Marshal(publicJWK)
		if err != nil {
			return ec.ErrIneligible
		}
		_, err = tx.Exec(ctx, `SELECT confirm_portable_holder($1,$2,$3,$4::jsonb,$5)`, principal, request, challenge, string(jwk), ec.Digest([]byte(proof)))
		return err
	})
}
