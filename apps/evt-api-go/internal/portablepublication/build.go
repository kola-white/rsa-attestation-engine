// Package portablepublication projects the existing authority journal and durable
// status allocation into the Stage 4D public representation. It does not establish
// delegation, adjudicate claims, retrieve credentials or activate publication.
package portablepublication

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/base64"
	"errors"
	"math/big"
	"net/url"
	"sort"
	"time"

	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/authority"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/credential"
	ec "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evidencecredential"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
)

const CohortBytes = 16384
const maximumVersion int64 = 9007199254740991

var ErrProjection = errors.New("portable_publication_source_unavailable")

// Config is an operator-approved public scope. AuthorizationID remains private;
// Employer is the explicitly approved public organization registry identifier.
// Neither is inferred from credential text or a network request.
type Config struct {
	AuthorizationID, Employer, TrustURI, StatusURI string
}
type StatusSlot struct {
	Index   int64
	Revoked bool
}
type Snapshot struct {
	ObservedAt time.Time
	Version    int64
	Authority  authority.AuthoritySnapshot
	Root       ec.KeyBinding
	Keys       []ec.KeyBinding
	// Only committed, reconciled allocations belong here. Padding is not proof
	// of issuance: the publisher must reconcile allocation history and retained
	// publication versions before accepting this authoritative source snapshot.
	Slots []StatusSlot
}
type Claims struct {
	Trust  pt.Manifest
	Status pt.StatusToken
}

func publicURI(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && u.Path != ""
}
func ceilSecond(t time.Time) int64 {
	n := t.Unix()
	if t.Nanosecond() != 0 {
		n++
	}
	return n
}
func publicKey(k ec.KeyBinding) (pt.Key, error) {
	fingerprint := ec.Fingerprint(k.PublicKey)
	if k.Issuer != ec.Issuer || k.KID == "" || k.Revoked || fingerprint == "" || k.Fingerprint != fingerprint || !k.ValidUntil.After(k.ValidFrom) {
		return pt.Key{}, ErrProjection
	}
	j := pt.JWK{Kty: "RSA", N: base64.RawURLEncoding.EncodeToString(k.PublicKey.N.Bytes()),
		E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.PublicKey.E)).Bytes()), KID: k.KID, Alg: "RS256", Use: "sig", Ops: []string{"verify"}}
	// Reuse the independent engine's key/profile restrictions.
	if _, err := pt.PEM(j); err != nil {
		return pt.Key{}, ErrProjection
	}
	p := pt.Key{JWK: j, From: ceilSecond(k.ValidFrom), Until: k.ValidUntil.Unix()}
	if p.From <= 0 || p.Until <= p.From || p.Until > maximumVersion {
		return pt.Key{}, ErrProjection
	}
	return p, nil
}

// Anchor derives explicit bounded public trust from an operator-selected,
// registered root. It does not infer trust from a JWT's own header or payload.
func Anchor(k ec.KeyBinding) (pt.Anchor, error) {
	p, err := publicKey(k)
	if err != nil {
		return pt.Anchor{}, err
	}
	return pt.Anchor{Issuer: k.Issuer, KID: k.KID, Key: p.JWK, ValidFrom: &p.From, ValidUntil: &p.Until}, nil
}

// Build accepts a trusted coherent snapshot, never an agent's authority assertion.
// It deliberately publishes one explicitly selected authorization, not every
// historical/synthetic relationship present in the private journal.
func Build(ctx context.Context, cfg Config, s Snapshot) (Claims, error) {
	if err := ctx.Err(); err != nil {
		return Claims{}, err
	}
	now := s.ObservedAt.Unix()
	if cfg.AuthorizationID == "" || cfg.Employer == "" || !publicURI(cfg.TrustURI) || !publicURI(cfg.StatusURI) || cfg.TrustURI == cfg.StatusURI || s.ObservedAt.IsZero() || now <= 0 || now > maximumVersion-1800 || s.Version <= 0 || s.Version > maximumVersion || len(s.Keys) == 0 || len(s.Keys) > 64 || len(s.Slots) > CohortBytes*8 || s.Authority.RecordedThrough.After(s.ObservedAt) {
		return Claims{}, ErrProjection
	}
	root, err := publicKey(s.Root)
	if err != nil || now < root.From || now >= root.Until {
		return Claims{}, ErrProjection
	}
	expires := now + 1800
	if expires > root.Until {
		expires = root.Until
	}
	// Preserve the inclusive age=900 policy boundary independently of exp.
	// Near root expiry, fail closed until governed key continuity is available.
	if expires <= now+900 {
		return Claims{}, ErrProjection
	}
	if _, err = authority.NewSnapshotAuthorityResolver(s.Authority); err != nil {
		return Claims{}, ErrProjection
	}
	var selected *authority.AuthoritySnapshotEntry
	for i := range s.Authority.Entries {
		e := &s.Authority.Entries[i]
		if e.Record.AuthorizationID == cfg.AuthorizationID {
			selected = e
		}
	}
	if selected == nil || selected.Record.IssuerID != ec.Issuer || selected.Record.AuthoritySubjectID != cfg.Employer || selected.Record.ClaimType != credential.ClaimTypeEmploymentRole {
		return Claims{}, ErrProjection
	}
	grants, err := authority.ProjectAuthorityGrants(selected.Record, &selected.Journal, s.Authority.RecordedThrough)
	if err != nil || len(grants) == 0 {
		return Claims{}, ErrProjection
	}
	m := pt.Manifest{Issuer: ec.Issuer, Subject: cfg.TrustURI, Iat: now, Exp: expires, Version: s.Version,
		Synthetic: false, Profile: pt.Profile, CredentialIssuer: ec.Issuer, VCT: ec.VCT,
		Status: pt.StatusKey{Issuer: ec.Issuer, URI: cfg.StatusURI, Purpose: "revocation", JWK: root.JWK}}
	seen := map[string]bool{}
	rootPublished := false
	for _, k := range s.Keys {
		p, err := publicKey(k)
		if err != nil || seen[k.KID] {
			return Claims{}, ErrProjection
		}
		seen[k.KID] = true
		if k.KID == s.Root.KID {
			if k.Fingerprint != s.Root.Fingerprint || !k.ValidFrom.Equal(s.Root.ValidFrom) || !k.ValidUntil.Equal(s.Root.ValidUntil) {
				return Claims{}, ErrProjection
			}
			rootPublished = true
		}
		m.Keys = append(m.Keys, p)
	}
	if !rootPublished {
		return Claims{}, ErrProjection
	}
	sort.Slice(m.Keys, func(i, j int) bool { return m.Keys[i].JWK.KID < m.Keys[j].JWK.KID })
	for _, g := range grants {
		from, until := ceilSecond(g.ValidFrom), root.Until
		if g.ValidUntil != nil && g.ValidUntil.Add(time.Microsecond).Unix() < until {
			until = g.ValidUntil.Add(time.Microsecond).Unix()
		}
		if until <= from {
			continue // Conservative second-granularity projection, never widen authority.
		}
		decision := "UNAUTHORIZED"
		if g.State == authority.AuthorityGrantActive {
			decision = "AUTHORIZED"
		} else if g.State != authority.AuthorityGrantInactive {
			return Claims{}, ErrProjection
		}
		m.Authority = append(m.Authority, pt.Grant{Employer: cfg.Employer, Claim: credential.ClaimTypeEmploymentRole, Policy: ec.Policy, From: from, Until: until, Decision: decision})
	}
	if len(m.Authority) == 0 {
		return Claims{}, ErrProjection
	}
	// Preserve the accepted one-bit Stage 4D representation: 0 means no recorded
	// revocation, 1 means revoked. Padding does not establish credential existence,
	// authenticity, authority or holder possession. Unknown trust remains separate.
	bits := make([]byte, CohortBytes)
	indices := map[int64]bool{}
	for _, slot := range s.Slots {
		if slot.Index < 0 || slot.Index >= CohortBytes*8 || indices[slot.Index] {
			return Claims{}, ErrProjection
		}
		indices[slot.Index] = true
		if slot.Revoked {
			bits[slot.Index/8] |= 1 << uint(slot.Index%8)
		}
	}
	var compressed bytes.Buffer
	w := zlib.NewWriter(&compressed)
	if _, err = w.Write(bits); err != nil {
		return Claims{}, err
	}
	if err = w.Close(); err != nil {
		return Claims{}, err
	}
	if err = ctx.Err(); err != nil {
		return Claims{}, err
	}
	return Claims{Trust: m, Status: pt.StatusToken{Issuer: ec.Issuer, Subject: cfg.StatusURI, Iat: now, Exp: expires, TTL: 900,
		Version: s.Version, Synthetic: false, VCT: ec.VCT, CredentialIssuer: ec.Issuer,
		List: pt.List{Bits: 1, Lst: base64.RawURLEncoding.EncodeToString(compressed.Bytes())}}}, nil
}
