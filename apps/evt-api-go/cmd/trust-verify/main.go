// Local public-artifact runner: trusted policy/anchor are supplied by operator.
package main

import (
	"encoding/json"
	"flag"
	"io"
	"os"

	hp "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/holderpresentation"
	t "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
	b "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portableverify"
)

type session struct {
	Inputs        []t.Input  `json:"inputs"`
	Presentations []hp.Input `json:"presentations"`
	Updates       []t.Input  `json:"updates"`
	Mode          string     `json:"mode"`
	Genuine       bool       `json:"genuine"` // trusted operator configuration, not a holder hint
}

func main() {
	stateDir := flag.String("state-dir", "", "Trusted private local verifier state directory; never a presentation input")
	flag.Parse()
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, (32<<20)+1))
	if e != nil || len(raw) > 32<<20 {
		os.Exit(2)
	}
	var s session
	if json.Unmarshal(raw, &s) != nil {
		os.Exit(2)
	}
	if s.Mode != "" && s.Mode != "holder" && s.Mode != "presentation" {
		os.Exit(2)
	}
	state := t.NewState()
	replay := hp.NewStore()
	commit := func() error { return nil }
	if s.Genuine && s.Mode != "" && *stateDir == "" {
		_, _ = os.Stderr.WriteString("STATE_REQUIRED: genuine presentation requires a private --state-dir\n")
		os.Exit(2)
	}
	if *stateDir != "" {
		var err error
		state, replay, commit, err = loadRetained(*stateDir)
		if err != nil {
			_, _ = os.Stderr.WriteString("STATE_UNAVAILABLE: reconcile retained state before retry\n")
			os.Exit(3)
		}
	}
	out := []any{}
	for n, in := range s.Inputs {
		if s.Mode != "" {
			if n >= len(s.Presentations) {
				os.Exit(2)
			}
			c := s.Presentations[n]
			calls := 0
			resolved := t.BindEvaluator(in, state)
			if s.Genuine {
				resolved = t.BindGenuineEvaluator(in, state)
			}
			evaluate := func(base b.Input) (b.Result, error) {
				calls++
				if calls == 2 && n < len(s.Updates) {
					if _, err := t.Verify(s.Updates[n], state); err != nil {
						return b.Result{}, err
					}
				}
				return resolved(base)
			}
			var r hp.Result
			if s.Mode == "holder" {
				r = hp.EvaluateHolderWithEvaluator(c, evaluate)
			} else {
				r = hp.VerifyWithEvaluator(c, replay, evaluate)
			}
			out = append(out, r)
		} else {
			r, e := t.Verify(in, state)
			if e != nil {
				out = append(out, map[string]string{"error": "INVALID_POLICY"})
			} else {
				out = append(out, r)
			}
		}
	}
	if commit() != nil {
		_, _ = os.Stderr.WriteString("STATE_UNCERTAIN: no positive receipt; reconcile before retry\n")
		os.Exit(3)
	}
	if json.NewEncoder(os.Stdout).Encode(out) != nil {
		os.Exit(2)
	}
}
