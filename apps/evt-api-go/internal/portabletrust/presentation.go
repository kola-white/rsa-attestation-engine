package portabletrust

import (
	"errors"

	hp "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/holderpresentation"
	b "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portableverify"
)

// BindEvaluator refuses cross-credential or policy substitution. No field in a
// credential/request can install this callback. Stage4C transport remains local.
func BindEvaluator(in Input, state *State) hp.CredentialEvaluator {
	return bindEvaluator(in, state, true)
}

// BindGenuineEvaluator is an explicit trusted integration choice. It accepts no
// synthetic anchor or policy allowing synthetic evidence. Configuring an anchor
// remains an operator/relying-party responsibility, never a holder assertion.
// This does not establish employer delegation or authorize credential issuance.
func BindGenuineEvaluator(in Input, state *State) hp.CredentialEvaluator {
	return bindEvaluator(in, state, false)
}

func bindEvaluator(in Input, state *State, synthetic bool) hp.CredentialEvaluator {
	return func(base b.Input) (b.Result, error) {
		denied := blank(in).Credential
		// Match the independent presentation engine's unclassified error result.
		// A rejected adapter context must not label evidence as genuine.
		denied.Synthetic = true
		if base.Credential != in.Credential || base.Policy.Now != in.Policy.Now || base.Policy.ExpectedSubject != in.Policy.ExpectedSubject || in.Anchor.Synthetic != synthetic || (!synthetic && (in.Policy.AllowSynthetic || in.Anchor.ValidFrom == nil || in.Anchor.ValidUntil == nil)) {
			return denied, errors.New("presentation context mismatch")
		}
		r, e := Verify(in, state)
		if e != nil {
			return denied, e
		}
		return r.Credential, e
	}
}
