package reviewersample

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	cp "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorprincipal"
	cs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorstate"
	ct "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectortest"
	cu "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorusage"
	hp "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/holderpresentation"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
	pa "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/presentationaccess"
)

func testFixture(t *testing.T) *Fixture {
	t.Helper()
	p, e := Generate(time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
	if e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(p)
	if e != nil {
		t.Fatal(e)
	}
	f, e := Parse(raw)
	if e != nil {
		t.Fatal("native sample fixture verification failed", e)
	}
	return f
}
func TestFixtureUsesDistinctBoundedSyntheticAuthority(t *testing.T) {
	f := testFixture(t)
	now := time.Now()
	packet := f.Trust()
	packet.Credential = f.private.Credential
	packet.Policy.Now = now.Unix()
	packet.Policy.ExpectedSubject = f.private.Subject
	packet.Trust, packet.Status = f.Material(context.Background())
	result, e := pt.Verify(packet, pt.NewState())
	if e != nil || !result.Credential.Eligible || !result.Credential.Synthetic {
		t.Fatal("actual sample crypto failed", e)
	}
	genuine := packet
	genuine.Anchor.Synthetic = false
	genuine.Policy.AllowSynthetic = false
	result, e = pt.Verify(genuine, pt.NewState())
	if e == nil && result.Credential.Eligible {
		t.Fatal("synthetic authority promoted to genuine")
	}
	raw, _ := json.Marshal(f.private)
	if _, e = Parse(raw, &f.root.PublicKey); e == nil {
		t.Fatal("known genuine key reused in sample")
	}
	reused := f.private
	reused.HolderKey = reused.BrokerKey
	raw, _ = json.Marshal(reused)
	if _, e = Parse(raw); e == nil {
		t.Fatal("key roles were reused")
	}
	long := f.private
	long.Until = long.From.Add(91 * 24 * time.Hour)
	raw, _ = json.Marshal(long)
	if _, e = Parse(raw); e == nil {
		t.Fatal("unbounded sample authority accepted")
	}
	before, _ := f.materialAt(f.private.From.Add(-time.Second))
	after, _ := f.materialAt(f.private.Until)
	if before.Availability != "UNAVAILABLE" || after.Availability != "UNAVAILABLE" {
		t.Fatal("sample key authority window ignored")
	}
}
func TestRuntimeAutomatesHolderNotVerificationAndPreservesGenuineState(t *testing.T) {
	db := ct.Postgres(t)
	ctx := context.Background()
	baseKey := bytes.Repeat([]byte{11}, 32)
	base, e := cs.NewSQL(db.Runtime, baseKey, db.Epoch)
	if e != nil {
		t.Fatal(e)
	}
	f := testFixture(t)
	tenant := hp.Hash("actual-synthetic-reviewer-connection")
	otherTenant := hp.Hash("foreign-connection")
	account := "f0000000-0000-4000-8000-000000000001"
	var admitted, active atomic.Bool
	active.Store(true)
	r, e := New(Config{Enabled: true, Account: account, Origin: "https://cvera.test.invalid", Base: base, StateKey: bytes.Repeat([]byte{12}, 32), ReferenceKey: bytes.Repeat([]byte{13}, 32), Fixture: f, Lookup: func(_ context.Context, got string) (pa.Recipient, error) {
		if got != tenant {
			return pa.Recipient{}, pa.ErrAccess
		}
		return pa.Recipient{Account: account, Label: "Synthetic Reviewer", AIClient: "ChatGPT"}, nil
	}, AccountActive: func(_ context.Context, a string) bool { return a == account && active.Load() }, Admission: admitted.Load})
	if e != nil {
		t.Fatal(e)
	}
	original := cs.Record{Kind: "transaction", Key: "protected-genuine-marker", Active: true, Expires: time.Now().Add(time.Hour), Value: []byte(`{"genuine":"unchanged"}`)}
	if e = base.Put(ctx, original); e != nil {
		t.Fatal(e)
	}
	if r.Ready(ctx) {
		t.Fatal("sample initialized itself")
	}
	if _, e = r.Install(ctx, true); e != nil {
		t.Fatal(e)
	}
	if r.Ready(ctx) {
		t.Fatal("DB installation bypassed independent operator admission")
	}
	admitted.Store(true)
	if !r.Ready(ctx) {
		t.Fatal("explicitly installed sample not ready")
	}
	if _, e = r.Install(ctx, false); e != nil {
		t.Fatal("installation failed exact reconciliation", e)
	}
	permitted := cp.WithCheck(ctx, tenant, func(context.Context) bool { return active.Load() })
	created, e := r.service.Create(permitted, tenant, "sample_runtime_request_one", pa.Purpose)
	if e != nil {
		t.Fatal(e)
	}
	waiting, e := r.service.Status(permitted, tenant, created.TransactionRef)
	if e != nil || waiting.Status != "WAITING_FOR_HOLDER" || waiting.PresentationRef != "" {
		t.Fatal("participant/verification invented", e)
	}
	if e = r.prepare(permitted, tenant, created.TransactionRef); e != nil {
		t.Fatal("native unattended participant failed", e)
	}
	submitted, e := r.service.Status(permitted, tenant, created.TransactionRef)
	if e != nil || submitted.Status != "SUBMITTED" || submitted.PresentationRef == "" {
		t.Fatal("holder did not submit", e)
	}
	if _, e = r.state.Get(ctx, "receipt", "made-up"); !errors.Is(e, cs.ErrNotFound) {
		t.Fatal("holder generated a verification receipt", e)
	}
	out, e := r.service.Verify(permitted, tenant, created.TransactionRef, submitted.PresentationRef)
	if e != nil || !out.Synthetic || out.Verification.Overall != "ACCEPTED_SYNTHETIC_PRESENTATION" || out.Verification.Consent != "NOT_OBSERVABLE" || out.Execution != "PERFORMED" {
		t.Fatal("actual native verification failed", e)
	}
	again, e := r.service.Verify(permitted, tenant, created.TransactionRef, submitted.PresentationRef)
	if e != nil || again.Execution != "RECONCILED" || again.EvaluatedAt != out.EvaluatedAt {
		t.Fatal("reconciliation changed result", e)
	}
	if _, e = r.service.Status(permitted, otherTenant, created.TransactionRef); e == nil {
		t.Fatal("foreign tenant accessed sample")
	}
	private, e := r.service.PrivateReceipt(ctx, account, out.ReceiptRef)
	if e != nil || len(private.Claims) == 0 {
		t.Fatal("normal recipient private receipt unavailable", e)
	}
	if _, e = r.service.PrivateReceipt(ctx, "foreign-account", out.ReceiptRef); e == nil {
		t.Fatal("foreign recipient read sample claims")
	}
	if e = r.service.DeletePrivateReceipt(ctx, account, out.ReceiptRef); e != nil {
		t.Fatal(e)
	}
	preserved, e := r.service.Verify(permitted, tenant, created.TransactionRef, submitted.PresentationRef)
	if e != nil || preserved.Execution != "RECONCILED" || preserved.EvaluatedAt != out.EvaluatedAt {
		t.Fatal("private deletion reset replay ledger", e)
	}
	got, e := base.Get(ctx, original.Kind, original.Key)
	if e != nil || !bytes.Equal(got.Value, original.Value) {
		t.Fatal("genuine state mutated by sample", e)
	}
	// Existing owner analytics must parse metadata and classify these as
	// synthetic, never external/genuine adoption; sample ciphertext stays out.
	owner, e := cs.NewSQL(db.Admin, baseKey, db.Epoch)
	if e != nil {
		t.Fatal(e)
	}
	records, e := owner.OwnerUsage(ctx)
	if e != nil {
		t.Fatal(e)
	}
	summary, e := cu.Summarize(records)
	if e != nil || len(summary.Days) != 1 {
		t.Fatal("sample broke owner counter export", e)
	}
	for _, record := range records {
		var d cu.Daily
		if json.Unmarshal(record.Value, &d) != nil || d.Class != "SYNTHETIC" {
			t.Fatal("sample misclassified as genuine")
		}
		if d.Events["VERIFICATION_ACCEPTED"] != 1 {
			t.Fatal("sample reconciliation inflated counters")
		}
	}
	// The same expensive-operation gate protects genuine verification and the
	// sample participant; the latter cannot add parallel signing/verification.
	r.service.OperationGate() <- struct{}{}
	if _, e = r.holder.Authorize(ctx, pa.Handoff{}); !errors.Is(e, pa.ErrBusy) {
		t.Fatal("sample did not share bounded operation gate", e)
	}
	<-r.service.OperationGate()
	// Reserve one remaining sample request slot. New creation is bounded;
	// idempotent retries consume no slot and quota denial commits no request.
	budget, e := r.state.Get(ctx, "trust", "sample-creation-budget")
	if e != nil {
		t.Fatal(e)
	}
	budget.Value, _ = json.Marshal(creationBudget{Day: time.Now().UTC().Format("2006-01-02"), Count: maxCreationsPerDay - 1})
	if e = r.state.Put(ctx, budget); e != nil {
		t.Fatal(e)
	}
	last, e := r.service.Create(permitted, tenant, "sample_last_allowed_request", pa.Purpose)
	if e != nil {
		t.Fatal(e)
	}
	retry, e := r.service.Create(permitted, tenant, "sample_last_allowed_request", pa.Purpose)
	if e != nil || retry.TransactionRef != last.TransactionRef {
		t.Fatal("idempotent retry charged quota", e)
	}
	if _, e = r.service.Create(permitted, tenant, "sample_over_quota_request", pa.Purpose); !errors.Is(e, pa.ErrBusy) {
		t.Fatal("sample quota not enforced", e)
	}
	counter, e := r.state.Get(ctx, "trust", "sample-creation-budget")
	var value creationBudget
	if e != nil || json.Unmarshal(counter.Value, &value) != nil || value.Count != maxCreationsPerDay {
		t.Fatal("quota failure corrupted budget", e)
	}
	active.Store(false)
	if r.Ready(ctx) {
		t.Fatal("inactive reviewer retained sample capability")
	}
	active.Store(true)
	admitted.Store(false)
	if r.Ready(ctx) {
		t.Fatal("operator withdrawal ignored")
	}
	if _, e = r.service.Verify(permitted, tenant, created.TransactionRef, submitted.PresentationRef); !errors.Is(e, pa.ErrFoundation) {
		t.Fatal("native transaction bypassed withdrawn hosted prerequisite", e)
	}
	admitted.Store(true)
	// A missing state component is held. Reconcile cannot reinstall it, and no
	// request/startup repair path exists. Epoch guard is tested independently.
	if _, e = db.Admin.Exec(`DELETE FROM connector_records WHERE kind='trust' AND record_key=$1`, r.state.prefix+r.holder.StateKey()); e != nil {
		t.Fatal(e)
	}
	if r.Ready(ctx) {
		t.Fatal("sample reported ready with missing replay state")
	}
	if _, e = r.Install(ctx, false); e == nil {
		t.Fatal("reconciliation reset missing state")
	}
	if _, e = r.Install(ctx, true); e == nil {
		t.Fatal("initial-install path repaired existing installed state")
	}
}
