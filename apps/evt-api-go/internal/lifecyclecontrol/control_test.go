package lifecyclecontrol

import (
	"encoding/json"
	db "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/db"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T) (Plan, Installation, []byte, []byte, time.Time) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	p := Plan{Version: 1, Operation: db.LifecycleOperation{ID: "11111111-1111-4111-8111-111111111111", GrantID: "22222222-2222-4222-8222-222222222222", ParentID: "33333333-3333-4333-8333-333333333333", Action: "RENEW", Actor: "synthetic operator"}, RootID: "33333333-3333-4333-8333-333333333333", SubjectID: "44444444-4444-4444-8444-444444444444", ParentDigest: strings.Repeat("a", 64), ClaimDigest: strings.Repeat("b", 64), ManifestDigest: strings.Repeat("c", 64), AuthorizationID: "synthetic-authority", Owner: "Synthetic holder", From: now.Add(-time.Minute), Until: now.Add(5 * time.Minute)}
	c := ConsentRecord{OperationID: p.Operation.ID, Action: p.Operation.Action, Combined: p.RootID, Holder: p.Owner, Actor: p.Operation.Actor, Reply: "I consent to this exact renewal", Reference: "synthetic-only-decision", Scope: "Synthetic consent fixture, not a real human decision", State: "CONSENT_RECORDED_OPERATION_NOT_EXECUTED"}
	cb, _ := json.Marshal(c)
	p.ConsentSHA256 = Digest(cb)
	instruction := strings.Repeat("Synthetic owner instruction; no genuine authority asserted. ", 3)
	m := Mandate{Owner: p.Owner, Actor: p.Operation.Actor, OperationID: p.Operation.ID, Parent: p.Operation.ParentID, Root: p.RootID, Action: p.Operation.Action, AuthorizationID: p.AuthorizationID, ConsentSHA256: p.ConsentSHA256, OwnerInstruction: instruction, InstructionSHA256: Digest([]byte(instruction)), From: p.From, Until: p.Until}
	mb, _ := json.Marshal(m)
	p.MandateSHA256 = Digest(mb)
	return p, Installation{Actor: p.Operation.Actor, Owner: p.Owner, SubjectID: p.SubjectID}, cb, mb, now
}
func TestInstalledEvidenceBoundary(t *testing.T) {
	p, i, c, m, now := fixture(t)
	if Validate(p, i, c, m, now, false) != nil {
		t.Fatal("synthetic documentary evidence refused")
	}
	for name, change := range map[string]func(*Plan, *Installation){
		"actor":               func(p *Plan, i *Installation) { p.Operation.Actor = "unauthorized" },
		"operation":           func(p *Plan, i *Installation) { p.Operation.ID = p.Operation.GrantID },
		"parent":              func(p *Plan, i *Installation) { p.Operation.ParentID = p.Operation.ID },
		"root":                func(p *Plan, i *Installation) { p.RootID = p.Operation.ID },
		"action":              func(p *Plan, i *Installation) { p.Operation.Action = "SUPERSEDE" },
		"subject":             func(p *Plan, i *Installation) { p.SubjectID = p.Operation.ID },
		"expired":             func(p *Plan, i *Installation) { p.From = now.Add(-10 * time.Minute); p.Until = now.Add(-time.Second) },
		"future":              func(p *Plan, i *Installation) { p.From = now.Add(time.Second) },
		"disabled":            func(p *Plan, i *Installation) { i.Disabled = true },
		"noncanonical_digest": func(p *Plan, i *Installation) { p.ClaimDigest = strings.Repeat("A", 64) },
		"oversized_window":    func(p *Plan, i *Installation) { p.Until = now.Add(time.Hour) },
	} {
		t.Run(name, func(t *testing.T) {
			copy, installed := p, i
			change(&copy, &installed)
			if Validate(copy, installed, c, m, now, false) == nil {
				t.Fatal("invalid scope accepted")
			}
		})
	}
	if Validate(p, i, nil, m, now, false) == nil || Validate(p, i, c, nil, now, false) == nil || Validate(p, i, append(c, ' '), m, now, false) == nil {
		t.Fatal("missing or changed source accepted")
	}
}
func TestWithdrawnConsentAndAuthorityCannotBeReplacedByReferences(t *testing.T) {
	for _, which := range []string{"consent_withdrawn", "consent_expired", "reference_only", "missing_actual_reply", "missing_instruction", "mandate_withdrawn", "authority_mismatch"} {
		t.Run(which, func(t *testing.T) {
			p, i, cb, mb, now := fixture(t)
			var c ConsentRecord
			var m Mandate
			_ = json.Unmarshal(cb, &c)
			_ = json.Unmarshal(mb, &m)
			switch which {
			case "consent_withdrawn":
				c.Withdrawn = true
			case "consent_expired":
				v := now.Add(-time.Second)
				c.Until = &v
			case "reference_only":
				c.Reply = ""
				c.Scope = ""
			case "missing_actual_reply":
				c.Reply = "owner says yes"
			case "missing_instruction":
				m.OwnerInstruction = "reference"
			case "mandate_withdrawn":
				m.Withdrawn = true
			case "authority_mismatch":
				m.AuthorizationID = "other"
			}
			cb, _ = json.Marshal(c)
			p.ConsentSHA256 = Digest(cb)
			m.ConsentSHA256 = p.ConsentSHA256
			mb, _ = json.Marshal(m)
			p.MandateSHA256 = Digest(mb)
			if Validate(p, i, cb, mb, now, false) == nil {
				t.Fatal("invalid actual decision/authority accepted despite matching hashes")
			}
		})
	}
}
func TestReconciliationIsHistoricalRetrievalNotNewAuthority(t *testing.T) {
	p, i, c, m, now := fixture(t)
	later := now.Add(time.Hour)
	i.Disabled = true
	if Validate(p, i, c, m, later, false) == nil || Validate(p, i, c, m, later, true) != nil {
		t.Fatal("expiry fence/reconciliation boundary")
	}
	p.Operation.Actor = "substitute"
	if Validate(p, i, c, m, later, true) == nil {
		t.Fatal("changed identity reconciled")
	}
}
