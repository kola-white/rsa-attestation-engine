package httpapi

import (
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/credential"
	ec "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evidencecredential"
	"testing"
)

func TestBoundStatusDoesNotInventRevocation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  credential.EvidenceResult
		revoked bool
		want    string
	}{
		{"good", credential.EvidenceValid, false, "not_revoked"},
		{"evidence-disqualified", credential.EvidenceInvalid, false, "unknown"},
		{"recorded-revocation", credential.EvidenceInvalid, true, "revoked"},
		{"missing-information", credential.EvidenceUnknown, false, "unknown"},
		{"contradictory-positive", credential.EvidenceValid, true, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := mapBoundStatusEvidence(ec.Outcome{Status: tc.status, Revoked: tc.revoked}); got != tc.want {
				t.Fatalf("got %s want %s", got, tc.want)
			}
		})
	}
}
