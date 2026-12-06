package evt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/golang-jwt/jwt/v5"
	ec "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evidencecredential"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
)

// These bounded token purposes reuse existing private-key custody. They expose
// no signing endpoint; a governed publisher must establish the source snapshot,
// eligible key, approved scope and durable publication intent before calling.
func (s *AttestationSigner) SignPortableTrust(ctx context.Context, claims pt.Manifest) (string, error) {
	if claims.Issuer != ec.Issuer || claims.CredentialIssuer != ec.Issuer || claims.Profile != pt.Profile || claims.VCT != ec.VCT || claims.Synthetic || claims.Version < 1 {
		return "", errors.New("unsupported_trust_publication")
	}
	return s.signPortable(ctx, "cvera-trust-material+jwt", claims)
}
func (s *AttestationSigner) SignPortableStatus(ctx context.Context, claims pt.StatusToken) (string, error) {
	if claims.Issuer != ec.Issuer || claims.CredentialIssuer != ec.Issuer || claims.VCT != ec.VCT || claims.Synthetic || claims.Version < 1 || claims.List.Bits != 1 {
		return "", errors.New("unsupported_status_publication")
	}
	return s.signPortable(ctx, "statuslist+jwt", claims)
}
func (s *AttestationSigner) signPortable(ctx context.Context, typ string, value any) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if s == nil || s.privateKey == nil {
		return "", errSignerNotConfigured()
	}
	body, err := json.Marshal(value)
	if err != nil || len(body) > pt.MaxBytes/2 {
		return "", errors.New("invalid_portable_publication")
	}
	var claims jwt.MapClaims
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err = decoder.Decode(&claims); err != nil {
		return "", errors.New("invalid_portable_publication")
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"], token.Header["typ"] = s.kid, typ
	return token.SignedString(s.privateKey)
}
