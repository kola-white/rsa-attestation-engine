package portablepublication

import (
	"context"
	"crypto/rsa"

	ec "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evidencecredential"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
)

type MaterialSigner interface {
	KeyID() string
	PublicKey() *rsa.PublicKey
	SignPortableTrust(context.Context, pt.Manifest) (string, error)
	SignPortableStatus(context.Context, pt.StatusToken) (string, error)
}

type Packet struct {
	Trust  pt.Artifact `json:"trustMaterial"`
	Status pt.Artifact `json:"statusMaterial"`
}

// Sign binds the configured private signer to the registered public root and
// validates its actual output through the existing trust engine. Returning a
// packet neither commits an outbox intent nor publishes it; those are separate
// durable operational steps, never a claim of successful distribution.
func Sign(ctx context.Context, cfg Config, snapshot Snapshot, signer MaterialSigner) (Packet, error) {
	if signer == nil || signer.KeyID() != snapshot.Root.KID || ec.Fingerprint(signer.PublicKey()) != snapshot.Root.Fingerprint {
		return Packet{}, ErrProjection
	}
	claims, err := Build(ctx, cfg, snapshot)
	if err != nil {
		return Packet{}, err
	}
	trust, err := signer.SignPortableTrust(ctx, claims.Trust)
	if err != nil {
		return Packet{}, ErrProjection
	}
	status, err := signer.SignPortableStatus(ctx, claims.Status)
	if err != nil {
		return Packet{}, ErrProjection
	}
	from, until := ceilSecond(snapshot.Root.ValidFrom), snapshot.Root.ValidUntil.Unix()
	anchor := pt.Anchor{Issuer: ec.Issuer, KID: snapshot.Root.KID, Key: claims.Trust.Status.JWK, ValidFrom: &from, ValidUntil: &until}
	policy := pt.Policy{Now: snapshot.ObservedAt.Unix(), Issuer: ec.Issuer, TrustURI: cfg.TrustURI, AuthorityMode: "CURRENT", MinTrustVersion: snapshot.Version, MinStatusVersion: snapshot.Version}
	if _, err = pt.InspectPublication(trust, status, anchor, policy, false); err != nil {
		return Packet{}, ErrProjection
	}
	return Packet{Trust: pt.Artifact{Availability: "AVAILABLE", JWS: trust}, Status: pt.Artifact{Availability: "AVAILABLE", JWS: status}}, nil
}
