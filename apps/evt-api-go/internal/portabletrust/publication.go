package portabletrust

import (
	"bytes"
	"compress/zlib"
	"errors"
	"io"
)

// readStatus is shared by credential consumption and publication inspection.
// A credential reference is checked against m.Status.URI before invoking it.
func readStatus(raw string, m Manifest, in Input) (StatusToken, []byte, error) {
	var st StatusToken
	invalid := errors.New("invalid portable status")
	if jwtPayload(raw, m.Status.JWK, "statuslist+jwt", &st) != nil || st.Issuer != m.Status.Issuer || st.Subject != m.Status.URI || st.Synthetic != in.Anchor.Synthetic || st.VCT != m.VCT || st.CredentialIssuer != m.CredentialIssuer || !times(st.Iat, st.Exp) || st.Iat > in.Policy.Now || st.TTL <= 0 || !number(st.TTL) || st.Version < 1 || !number(st.Version) || st.List.Bits != 1 {
		return StatusToken{}, nil, invalid
	}
	compressed, err := decode64(st.List.Lst)
	if err != nil || len(compressed) > MaxBytes {
		return StatusToken{}, nil, invalid
	}
	r := bytes.NewReader(compressed)
	z, err := zlib.NewReader(r)
	if err != nil {
		return StatusToken{}, nil, invalid
	}
	list, err := io.ReadAll(io.LimitReader(z, MaxBytes+1))
	z.Close()
	if err != nil || r.Len() != 0 || len(list) < 16384 || len(list) > MaxBytes {
		return StatusToken{}, nil, invalid
	}
	return st, list, nil
}

type PublicationMetadata struct {
	TrustVersion, StatusVersion int64
	TrustIat, StatusIat         int64
	StatusURI, StatusIssuer     string
	// Authenticated bulk bits permit a publisher to reject reversal of an
	// irreversible revocation after recovery. They reveal no credential index.
	StatusBits []byte
}

// InspectPublication authenticates distribution artifacts through the same
// engine as Verify. It is not credential verification or an authority decision.
// Historical inspection permits stale prior publication for rollback comparison;
// it never supplies a successful current-reliance result.
func InspectPublication(trust, status string, anchor Anchor, policy Policy, historical bool) (PublicationMetadata, error) {
	in := Input{Anchor: anchor, Policy: policy}
	invalid := errors.New("invalid portable publication")
	if !anchorWindow(anchor) || (!anchor.Synthetic && (anchor.ValidFrom == nil || anchor.ValidUntil == nil || policy.AllowSynthetic)) || !number(policy.Now) || policy.Now == 0 || !number(max(policy.MaxStatusAge)) || !number(max(policy.MaxTrustAge)) || !number(policy.MinTrustVersion) || !number(policy.MinStatusVersion) || !uri(policy.TrustURI) || policy.Issuer == "" || (policy.AuthorityMode != "CURRENT" && policy.AuthorityMode != "ISSUANCE_TIME") || anchor.Issuer == "" || anchor.KID != anchor.Key.KID || (anchor.Synthetic && !policy.AllowSynthetic) {
		return PublicationMetadata{}, invalid
	}
	var m Manifest
	if jwtPayload(trust, anchor.Key, "cvera-trust-material+jwt", &m) != nil || !manifestOK(m, in) {
		return PublicationMetadata{}, invalid
	}
	st, bits, err := readStatus(status, m, in)
	if err != nil {
		return PublicationMetadata{}, invalid
	}
	if !historical && (m.Exp <= policy.Now || policy.Now-m.Iat > max(policy.MaxTrustAge) || st.Exp <= policy.Now || policy.Now-st.Iat > max(policy.MaxStatusAge) || policy.Now-st.Iat > st.TTL || m.Version < policy.MinTrustVersion || st.Version < policy.MinStatusVersion) {
		return PublicationMetadata{}, invalid
	}
	return PublicationMetadata{TrustVersion: m.Version, StatusVersion: st.Version, TrustIat: m.Iat, StatusIat: st.Iat, StatusURI: m.Status.URI, StatusIssuer: m.Status.Issuer, StatusBits: bits}, nil
}

// ObservePublication refreshes public trust/status high-water state without a
// credential, subject, holder proof or employment authority decision. It uses
// the existing Verify and publication inspection paths, not another verifier.
// Preserve Snapshot even on error: a newer authenticated trust descriptor may
// have been observed before an invalid, rolled-back or stale status response.
func ObservePublication(trust, status string, anchor Anchor, policy Policy, state *State) (PublicationMetadata, error) {
	invalid := errors.New("public trust refresh unavailable")
	in := Input{Anchor: anchor, Policy: policy, Trust: &Artifact{Availability: "AVAILABLE", JWS: trust}}
	// With no credential this call can authenticate/retain only public trust.
	// Its credential result is not accepted or exposed as a verification result.
	r, e := Verify(in, state)
	if e != nil || r.Material != "VALID" {
		return PublicationMetadata{}, invalid
	}
	metadata, e := InspectPublication(trust, status, anchor, policy, false)
	if e != nil {
		return PublicationMetadata{}, invalid
	}
	var manifest Manifest
	if jwtPayload(trust, anchor.Key, "cvera-trust-material+jwt", &manifest) != nil {
		return PublicationMetadata{}, invalid
	}
	sc := scope(in)
	sk := sc + "/status/" + manifest.Status.URI
	if state.retainStatus(sc+"/trust", trust, sk, status, metadata.StatusVersion, metadata.StatusIat, policy.MinStatusVersion) != "RETAINED" {
		return PublicationMetadata{}, invalid
	}
	t, s := state.matches(sc+"/trust", trust, sk, status)
	if !t || !s {
		return PublicationMetadata{}, invalid
	}
	return metadata, nil
}
