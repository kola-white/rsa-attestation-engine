package httpapi

import (
	"context"
	"encoding/json"
	"github.com/google/uuid"
	db "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/db"
	ec "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evidencecredential"
	lc "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/lifecyclecontrol"
	"testing"
	"time"
)

func operatorPlan(t *testing.T, x issuedFixture, engine *db.IssuanceEngine, parent db.IssuanceResult, root, action string) (lc.Plan, lc.Installation, []byte, []byte) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	p := lc.Plan{Version: 1, Operation: db.LifecycleOperation{ID: uuid.NewString(), GrantID: uuid.NewString(), ParentID: parent.CredentialID, Action: action, Actor: "synthetic approved operator"}, RootID: root, ParentDigest: ec.Digest([]byte(parent.Credential)), Owner: "Synthetic holder", AuthorizationID: x.authorityID, From: now.Add(-time.Second), Until: now.Add(5 * time.Minute)}
	if e := engine.WithFacts(context.Background(), p.ParentDigest, func(f ec.Facts) error {
		p.SubjectID = f.Claims.Subject
		p.ClaimDigest = f.Claims.Evidence.SnapshotDigest
		p.ManifestDigest = f.Claims.Evidence.ManifestDigest
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	reply := map[string]string{"RENEW": "I consent to this exact renewal", "SUPERSEDE": "I consent to this exact supersession", "WITHDRAW_DERIVED": "I consent to this exact derived-lineage withdrawal"}[action]
	cb, _ := json.Marshal(lc.ConsentRecord{OperationID: p.Operation.ID, Action: action, Parent: parent.CredentialID, Root: root, Holder: p.Owner, Actor: p.Operation.Actor, Reply: reply, Reference: "synthetic-only-holder-decision", Scope: "Synthetic exact operation; not real consent", State: "CONSENT_RECORDED_OPERATION_NOT_EXECUTED"})
	p.ConsentSHA256 = lc.Digest(cb)
	instruction := "Synthetic local test instruction only. No genuine issuer authority or human approval is asserted by this fixture. Invoke only this exact named operation."
	mb, _ := json.Marshal(lc.Mandate{Owner: p.Owner, Actor: p.Operation.Actor, OperationID: p.Operation.ID, Parent: parent.CredentialID, Root: root, Action: action, AuthorizationID: p.AuthorizationID, ConsentSHA256: p.ConsentSHA256, OwnerInstruction: instruction, InstructionSHA256: lc.Digest([]byte(instruction)), From: p.From, Until: p.Until})
	p.MandateSHA256 = lc.Digest(mb)
	return p, lc.Installation{Actor: p.Operation.Actor, Owner: p.Owner, SubjectID: p.SubjectID}, cb, mb
}
func TestLifecycleOperatorActualBoundaryAndEngine(t *testing.T) {
	x, engine, original := lifecycleSetup(t, true)
	watch := &lifecycleSigner{Signer: engine.Signer}
	engine.Signer = watch
	s := lc.Service{DB: engine.DB, Engine: engine}
	ctx := context.Background()
	p, installed, consent, mandate := operatorPlan(t, x, engine, original, original.CredentialID, "RENEW")
	if _, e := s.Run(ctx, p, installed, consent, mandate, "check"); e != nil {
		t.Fatal("authenticated preflight", e)
	}
	bad := p
	bad.Operation.Actor = "unauthorized"
	if _, e := s.Run(ctx, bad, installed, consent, mandate, "execute"); e == nil {
		t.Fatal("unauthorized actor")
	}
	if _, e := s.Run(ctx, p, installed, nil, mandate, "execute"); e == nil {
		t.Fatal("missing consent")
	}
	invalidAuthority := p
	invalidAuthority.AuthorizationID = "unrecorded-issuer-authority"
	var badMandate lc.Mandate
	_ = json.Unmarshal(mandate, &badMandate)
	badMandate.AuthorizationID = invalidAuthority.AuthorizationID
	badBytes, _ := json.Marshal(badMandate)
	invalidAuthority.MandateSHA256 = lc.Digest(badBytes)
	if _, e := s.Run(ctx, invalidAuthority, installed, consent, badBytes, "execute"); e == nil {
		t.Fatal("operator evidence substituted for actual issuer authority")
	}
	var grants int
	_ = x.f.pool.QueryRow(ctx, `SELECT count(*) FROM portable_lifecycle_grants`).Scan(&grants)
	if grants != 0 || watch.calls.Load() != 0 {
		t.Fatal("rejected requests changed state")
	}
	out, e := s.Run(ctx, p, installed, consent, mandate, "execute")
	if e != nil || out.Issued.Credential == "" {
		t.Fatal("actual invocation failed", e)
	}
	// Simulate losing the runner response, then reconcile through the same actual
	// boundary. Existing accepted backend evidence separately drops COMMIT ACK.
	recovered, e := s.Run(ctx, p, installed, consent, mandate, "reconcile")
	if e != nil || recovered.Issued != out.Issued || !recovered.Reconciled {
		t.Fatal("lost runner response not reconciled", e)
	}
	replay, e := s.Run(ctx, p, installed, consent, mandate, "execute")
	if e != nil || replay.Issued != out.Issued || watch.calls.Load() != 1 {
		t.Fatal("duplicate signing", e)
	}
	p2, i2, c2, m2 := operatorPlan(t, x, engine, out.Issued, original.CredentialID, "SUPERSEDE")
	successor, e := s.Run(ctx, p2, i2, c2, m2, "execute")
	if e != nil {
		t.Fatal("supersession", e)
	}
	withdraw, iw, cw, mw := operatorPlan(t, x, engine, out.Issued, original.CredentialID, "WITHDRAW_DERIVED")
	withdraw.Lineage = []string{out.Issued.CredentialID, successor.Issued.CredentialID}
	var decision lc.ConsentRecord
	_ = json.Unmarshal(cw, &decision)
	decision.Lineage = withdraw.Lineage
	cw, _ = json.Marshal(decision)
	withdraw.ConsentSHA256 = lc.Digest(cw)
	var technical lc.Mandate
	_ = json.Unmarshal(mw, &technical)
	technical.ConsentSHA256 = withdraw.ConsentSHA256
	mw, _ = json.Marshal(technical)
	withdraw.MandateSHA256 = lc.Digest(mw)
	wrong := withdraw
	wrong.Lineage = []string{out.Issued.CredentialID}
	if _, e = s.Run(ctx, wrong, iw, cw, mw, "execute"); e == nil {
		t.Fatal("unapproved descendant scope")
	}
	if _, e = s.Run(ctx, withdraw, iw, cw, mw, "execute"); e != nil {
		t.Fatal("withdraw", e)
	}
	if _, e = s.Run(ctx, withdraw, iw, cw, mw, "reconcile"); e != nil {
		t.Fatal("withdraw reconciliation", e)
	}
	var good int
	var rootLive bool
	_ = x.f.pool.QueryRow(ctx, `SELECT count(*) FROM portable_status_allocations WHERE state=0`).Scan(&good)
	_ = x.f.pool.QueryRow(ctx, `SELECT revoked_at IS NULL FROM evidence_issued_credentials WHERE credential_id=$1`, original.CredentialID).Scan(&rootLive)
	if good != 1 || !rootLive || watch.calls.Load() != 2 {
		t.Fatal("root/status/signing scope")
	}
	var activeGrants int
	_ = x.f.pool.QueryRow(ctx, `SELECT count(*) FROM portable_lifecycle_grants WHERE revoked_at IS NULL`).Scan(&activeGrants)
	if activeGrants != 0 {
		t.Fatal("completed operation grant left active")
	}
	lifecycleCounts(t, x, 2)
}
