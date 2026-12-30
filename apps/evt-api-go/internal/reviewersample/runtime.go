package reviewersample

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"time"

	"github.com/google/uuid"
	cp "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorprincipal"
	cs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorstate"
	cu "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorusage"
	ec "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evidencecredential"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
	pa "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/presentationaccess"
)

type Config struct {
	OperationGate          chan struct{}
	Enabled                bool
	Account                string
	Origin                 string
	Base                   cs.Store
	StateKey, ReferenceKey []byte
	Fixture                *Fixture
	// Lookup must resolve an actual, active consented OAuth connection. No tool
	// argument/header can establish account, cohort or synthetic authority.
	Lookup        func(context.Context, string) (pa.Recipient, error)
	AccountActive func(context.Context, string) bool
	// Admission reads an independent protected operator installation receipt.
	// The API's existing read-only secret mount cannot create or rewrite it.
	Admission func() bool
}
type Runtime struct {
	config  Config
	state   *ScopedStore
	service *pa.Service
	holder  *pa.SyntheticHolder
	marker  string
}

func (f *Fixture) brokerPEM() string {
	b, _ := x509.MarshalPKIXPublicKey(&f.broker.PublicKey)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: b}))
}
func New(c Config) (*Runtime, error) {
	if c.Base == nil || c.Fixture == nil || len(c.StateKey) != 32 || len(c.ReferenceKey) != 32 || c.Lookup == nil || c.AccountActive == nil || c.Admission == nil || c.Account == "" || c.Account == c.Fixture.private.Subject {
		return nil, ErrSample
	}
	if id, e := uuid.Parse(c.Account); e != nil || id.String() != c.Account || id == uuid.Nil {
		return nil, ErrSample
	}
	if string(c.StateKey) == string(c.ReferenceKey) {
		return nil, ErrSample
	}
	scope, e := NewScopedStore(c.Base, c.Fixture.private.Generation, c.StateKey)
	if e != nil {
		return nil, e
	}
	r := &Runtime{config: c, state: scope}
	recipient := func(ctx context.Context, tenant string) (pa.Recipient, error) {
		who, e := c.Lookup(ctx, tenant)
		if e != nil || who.Account != c.Account || !c.AccountActive(ctx, c.Account) {
			return pa.Recipient{}, pa.ErrAccess
		}
		return who, nil
	}
	usage, e := cu.New(c.Base, c.ReferenceKey, c.Fixture.private.Generation, pa.Synthetic, nil)
	if e != nil {
		return nil, ErrSample
	}
	fixture := c.Fixture
	flow, e := pa.New(pa.Config{OperationGate: c.OperationGate, Origin: c.Origin, Portal: c.Origin, Mode: pa.Synthetic, Generation: fixture.private.Generation, KID: "sample-request-" + fixture.private.Generation, ReferenceKey: c.ReferenceKey, Signer: fixture.broker, SignerFrom: fixture.private.From, SignerUntil: fixture.private.Until, State: scope, Trust: fixture.Trust(), Material: fixture.Material, Authorize: cp.Check, GenuineReady: func(ctx context.Context) bool {
		return c.Enabled && c.Admission() && fixture.Ready(time.Now()) && c.AccountActive(ctx, c.Account)
	}, Observe: func(ctx context.Context, event, tenant string, now time.Time) error {
		if event == "REQUEST_CREATED" {
			if e := r.chargeCreation(ctx, now); e != nil {
				return e
			}
		}
		return usage.Record(ctx, event, tenant, now)
	}, Recipient: recipient, Credential: func(_ context.Context, subject, digest string) (pa.Selection, error) {
		if subject != fixture.private.Subject || digest != ec.Digest([]byte(fixture.private.Credential)) {
			return pa.Selection{}, pa.ErrConsent
		}
		return pa.Selection{Subject: subject, Digest: digest, Synthetic: true}, nil
	}})
	if e != nil {
		return nil, e
	}
	holder, e := pa.NewSyntheticHolder(pa.SyntheticHolderPolicy{OperationGate: flow.OperationGate(), Profile: Profile, Subject: fixture.private.Subject, Credential: fixture.private.Credential, Origin: c.Origin, KID: "sample-request-" + fixture.private.Generation, VerifierKey: fixture.brokerPEM(), From: fixture.private.From, Until: fixture.private.Until, Key: fixture.holder, Trust: fixture.Trust(), State: scope, Material: fixture.Material, Recipient: recipient})
	if e != nil {
		return nil, e
	}
	r.service = flow
	r.holder = holder
	// Bind installed state to this exact fixture/account/keys without exposing
	// any key, claim or password in installation metadata.
	marker, e := json.Marshal(map[string]any{"profile": Profile, "account": c.Account, "fixture": fixture.Summary(), "state_key_sha256": ec.Digest(c.StateKey), "reference_key_sha256": ec.Digest(c.ReferenceKey)})
	if e != nil {
		return nil, ErrSample
	}
	r.marker = ec.Digest(marker)
	return r, nil
}
func (r *Runtime) checkState(ctx context.Context) error {
	marker, e := r.state.Get(ctx, "trust", "runtime-installation")
	if e != nil || !marker.Active || string(marker.Value) != r.marker {
		return pa.ErrState
	}
	verifier, e := r.state.Get(ctx, "trust", pa.ProfileStateKey(r.config.Fixture.trust))
	if e != nil || !verifier.Active {
		return pa.ErrState
	}
	retained, e := pt.RestoreState(verifier.Value)
	if e != nil {
		return pa.ErrState
	}
	packet := r.config.Fixture.Trust()
	packet.Credential = r.config.Fixture.private.Credential
	packet.Policy.Now = time.Now().Unix()
	packet.Policy.ExpectedSubject = r.config.Fixture.private.Subject
	packet.Trust, packet.Status = r.config.Fixture.Material(ctx)
	result, e := pt.Verify(packet, retained)
	if e != nil || !result.Credential.Eligible || !result.Credential.Synthetic {
		return pa.ErrFoundation
	}
	if e = r.holder.ValidateState(ctx); e != nil {
		return e
	}
	budget, e := r.state.Get(ctx, "trust", "sample-creation-budget")
	var value creationBudget
	if e != nil || !budget.Active || json.Unmarshal(budget.Value, &value) != nil || value.Count < 0 || value.Count > maxCreationsPerDay || value.Day > time.Now().UTC().Format("2006-01-02") {
		return pa.ErrState
	}
	return nil
}
func (r *Runtime) Ready(ctx context.Context) bool {
	return r != nil && r.config.Enabled && r.config.Admission() && r.config.Fixture.Ready(time.Now()) && r.config.AccountActive(ctx, r.config.Account) && r.checkState(ctx) == nil
}

// Install writes only the new synthetic namespace. The explicit trusted
// operator passes create=true only for a fresh bounded installation operation.
// Reconciliation never reseeds missing state. API startup/requests never call it.
func (r *Runtime) Install(ctx context.Context, create bool) (string, error) {
	if !r.config.Enabled || !r.config.Fixture.Ready(time.Now()) || !r.config.AccountActive(ctx, r.config.Account) {
		return "", ErrSample
	}
	tx, e := r.state.Begin(ctx)
	if e != nil {
		return "", pa.ErrState
	}
	defer r.state.Rollback(tx)
	if !r.config.Fixture.Ready(time.Now()) || !r.config.AccountActive(tx, r.config.Account) {
		return "", pa.ErrFoundation
	}
	marker, e := r.state.Get(tx, "trust", "runtime-installation")
	if e == nil {
		if !marker.Active || string(marker.Value) != r.marker || r.checkState(tx) != nil {
			return "", pa.ErrState
		}
		return "SYNTHETIC_INSTALLATION_RECONCILED", nil
	}
	if !errors.Is(e, cs.ErrNotFound) || !create {
		return "", pa.ErrState
	}
	keys := []string{pa.ProfileStateKey(r.config.Fixture.trust), r.holder.StateKey()}
	for _, key := range keys {
		if _, e = r.state.Get(tx, "trust", key); !errors.Is(e, cs.ErrNotFound) {
			return "", pa.ErrState
		}
	}
	snapshot, e := pt.NewState().Snapshot()
	if e != nil {
		return "", pa.ErrState
	}
	expires := time.Now().Add(30 * 24 * time.Hour)
	if r.config.Fixture.private.Until.Before(expires) {
		expires = r.config.Fixture.private.Until
	}
	a := cs.Record{Kind: "trust", Key: keys[0], Active: true, Expires: expires, Value: snapshot}
	b, e := r.holder.InitialState()
	if e != nil {
		return "", e
	}
	m := cs.Record{Kind: "trust", Key: "runtime-installation", Active: true, Expires: expires, Value: []byte(r.marker)}
	budgetValue, _ := json.Marshal(creationBudget{Day: time.Now().UTC().Format("2006-01-02"), Count: 0})
	budget := cs.Record{Kind: "trust", Key: "sample-creation-budget", Active: true, Expires: expires, Value: budgetValue}
	for _, record := range []cs.Record{a, b, m, budget} {
		if e = r.state.Put(tx, record); e != nil {
			return "", pa.ErrState
		}
	}
	if e = r.state.Commit(tx); e != nil {
		return "", pa.ErrState
	}
	return "SYNTHETIC_NAMESPACE_INSTALLED_NOT_PUBLICLY_ENABLED", nil
}

// Maintain renews existing sample leases under the original finite fixture
// authority, never initializes missing state or extends genuine authority.
func (r *Runtime) Maintain(ctx context.Context) error {
	if !r.Ready(ctx) {
		return pa.ErrFoundation
	}
	tx, e := r.state.Begin(ctx)
	if e != nil {
		return pa.ErrState
	}
	defer r.state.Rollback(tx)
	if e = r.checkState(tx); e != nil {
		return e
	}
	now := time.Now()
	expires := now.Add(30 * 24 * time.Hour)
	if r.config.Fixture.private.Until.Before(expires) {
		expires = r.config.Fixture.private.Until
	}
	for _, key := range []string{"runtime-installation", pa.ProfileStateKey(r.config.Fixture.trust), r.holder.StateKey(), "sample-creation-budget"} {
		record, e := r.state.Get(tx, "trust", key)
		if e != nil || !record.Active {
			return pa.ErrState
		}
		if record.Expires.Before(now.Add(14*24*time.Hour)) && expires.After(record.Expires) {
			record.Expires = expires
			if e = r.state.Put(tx, record); e != nil {
				return pa.ErrState
			}
		}
	}
	if e = r.state.Commit(tx); e != nil {
		return pa.ErrState
	}
	return nil
}
func (r *Runtime) prepare(ctx context.Context, tenant, ref string) error {
	if !r.Ready(ctx) {
		return pa.ErrFoundation
	}
	// Re-resolve active recipient authority even though this participant owns
	// only synthetic data. Verification is still a separate public tool call.
	who, e := r.config.Lookup(ctx, tenant)
	if e != nil || who.Account != r.config.Account {
		return pa.ErrAccess
	}
	stage, e := r.stage(ctx, tenant, ref)
	if e != nil {
		return e
	}
	switch stage {
	case "SUBMITTED", "VERIFIED":
		return nil
	case "WAITING_FOR_HOLDER", "HOLDER_SELECTED":
	default:
		return pa.ErrUnavailable
	}
	handoff, e := r.service.Select(ctx, r.config.Fixture.private.Subject, ref, ec.Digest([]byte(r.config.Fixture.private.Credential)))
	if e != nil {
		return e
	}
	upload, e := r.holder.Authorize(ctx, handoff)
	if e != nil {
		return e
	}
	_, e = r.service.Submit(ctx, handoff.TransferToken, upload)
	return e
}
func (r *Runtime) Summary() map[string]any {
	v := r.config.Fixture.Summary()
	v["account"] = r.config.Account
	v["installation_sha256"] = r.marker
	return v
}
func (r *Runtime) PublicKeyFingerprints() []string {
	f := r.config.Fixture
	out := []string{}
	for _, k := range []*rsa.PrivateKey{f.root, f.issuer, f.broker, f.holder} {
		out = append(out, ec.Fingerprint(&k.PublicKey))
	}
	return out
}

// This sample-only budget bounds its footprint in the shared store. Native
// idempotent repeats do not invoke Observe and do not consume another slot.
const maxCreationsPerDay = 32

type creationBudget struct {
	Day   string `json:"day"`
	Count int    `json:"count"`
}

func (r *Runtime) chargeCreation(ctx context.Context, now time.Time) error {
	record, e := r.state.Get(ctx, "trust", "sample-creation-budget")
	var budget creationBudget
	if e != nil || !record.Active || json.Unmarshal(record.Value, &budget) != nil || budget.Count < 0 || budget.Count > maxCreationsPerDay {
		return pa.ErrState
	}
	day := now.UTC().Format("2006-01-02")
	if day < budget.Day {
		return pa.ErrState
	}
	if day > budget.Day {
		budget = creationBudget{Day: day}
	}
	if budget.Count >= maxCreationsPerDay {
		return pa.ErrBusy
	}
	budget.Count++
	record.Value, e = json.Marshal(budget)
	if e != nil {
		return pa.ErrState
	}
	return r.state.Put(ctx, record)
}
