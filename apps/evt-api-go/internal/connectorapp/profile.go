package connectorapp

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
)

// Public holder installation metadata only. Secrets, grants, internal paths,
// client-supplied roots and an asserted readiness decision are absent.
func holderProfile(f FileConfig, key *rsa.PublicKey, account string) (map[string]any, error) {
	der, e := x509.MarshalPKIXPublicKey(key)
	if e != nil {
		return nil, ErrConfig
	}
	p := f.Trust.Policy
	policy := map[string]any{"expectedSubject": account, "issuer": p.Issuer, "trustURI": p.TrustURI, "allowSynthetic": false, "authorityMode": p.AuthorityMode, "minTrustVersion": p.MinTrustVersion, "minStatusVersion": p.MinStatusVersion}
	if p.MaxTrustAge != nil {
		policy["maxTrustAgeSeconds"] = *p.MaxTrustAge
	}
	if p.MaxStatusAge != nil {
		policy["maxStatusAgeSeconds"] = *p.MaxStatusAge
	}
	return map[string]any{"contract": "cvera.mcp03.holder-profile.v1", "anchor": f.Trust.Anchor, "policy": policy, "statusURL": f.StatusURL,
		"broker": map[string]any{"kid": f.RequestKID, "key": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), "responseURI": f.Origin + "/mcp03/holder/submit", "validFrom": f.RequestFrom.Unix(), "validUntil": f.RequestUntil.Unix()}}, nil
}
