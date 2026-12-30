package presentationaccess

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"

	cs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorstate"
	hp "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/holderpresentation"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
	pv "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portableverify"
)

// This capability exists only on the restricted synthetic namespace wrapper,
// never the genuine SQL store or a caller-supplied HTTP/AI assertion.
type SyntheticHolderStore interface {
	cs.Store
	SyntheticScope() string
}
type SyntheticHolderPolicy struct {
	OperationGate                                          chan struct{}
	Profile, Subject, Credential, Origin, KID, VerifierKey string
	From, Until                                            time.Time
	Key                                                    *rsa.PrivateKey
	Trust                                                  pt.Input
	State                                                  SyntheticHolderStore
	Material                                               func(context.Context) (*pt.Artifact, *pt.Artifact)
	Recipient                                              func(context.Context, string) (Recipient, error)
}
type SyntheticHolder struct {
	policy   SyntheticHolderPolicy
	stateKey string
}
type sampleRequest struct {
	InputSHA256 string `json:"inputSHA256"`
	Expires     int64  `json:"expires"`
}
type sampleHolderState struct {
	Snapshot json.RawMessage          `json:"snapshot"`
	Requests map[string]sampleRequest `json:"requests"`
}
type sampleRelease struct {
	InputSHA256 string `json:"inputSHA256"`
	Upload      Upload `json:"upload"`
}

func NewSyntheticHolder(p SyntheticHolderPolicy) (*SyntheticHolder, error) {
	if p.OperationGate == nil || cap(p.OperationGate) != 1 || p.Profile != "cvera.marketplace.synthetic-participant.v1" || p.Subject == "" || p.Credential == "" || p.Key == nil || p.Key.Validate() != nil || p.Key.N.BitLen() < 3072 || p.State == nil || p.State.SyntheticScope() == "" || p.Material == nil || p.Recipient == nil || !p.Trust.Anchor.Synthetic || !p.Trust.Policy.AllowSynthetic || p.From.IsZero() || !p.Until.After(p.From) || p.Until.Sub(p.From) > 90*24*time.Hour || p.Origin == "" || p.VerifierKey == "" || p.KID == "" {
		return nil, ErrFoundation
	}
	raw, e := claimsFrom(p.Credential)
	if e != nil {
		return nil, ErrFoundation
	}
	var c map[string]any
	if json.Unmarshal(raw, &c) != nil || c["synthetic"] != true || c["sub"] != p.Subject {
		return nil, ErrFoundation
	}
	cnf, ok := c["cnf"].(map[string]any)
	if !ok {
		return nil, ErrFoundation
	}
	key, e := hp.ParseHolderJWK(cnf["jwk"])
	if e != nil || key.N.Cmp(p.Key.N) != 0 || key.E != p.Key.E {
		return nil, ErrFoundation
	}
	return &SyntheticHolder{policy: p, stateKey: "sample-holder/" + digest(p.Credential)}, nil
}
func (s *SyntheticHolder) InitialState() (cs.Record, error) {
	snapshot, e := pt.NewState().Snapshot()
	if e != nil {
		return cs.Record{}, ErrState
	}
	value, e := json.Marshal(sampleHolderState{Snapshot: snapshot, Requests: map[string]sampleRequest{}})
	if e != nil {
		return cs.Record{}, ErrState
	}
	expires := time.Now().Add(30 * 24 * time.Hour)
	if s.policy.Until.Before(expires) {
		expires = s.policy.Until
	}
	return cs.Record{Kind: "trust", Key: s.stateKey, Subject: s.policy.Subject, Active: true, Expires: expires, Value: value}, nil
}
func (s *SyntheticHolder) StateKey() string { return s.stateKey }

// Authorize acts only for this dedicated synthetic participant. It signs an
// actual holder proof after native request/trust checks; it never verifies a
// recipient result, claims human approval, changes policy or handles genuine keys.
func (s *SyntheticHolder) Authorize(ctx context.Context, h Handoff) (Upload, error) {
	p := s.policy
	select {
	case p.OperationGate <- struct{}{}:
		defer func() { <-p.OperationGate }()
	default:
		return Upload{}, ErrBusy
	}
	now := time.Now().UTC()
	n := now.Unix()
	if now.Before(p.From) || !now.Before(p.Until) || h.Contract != Contract || !refPattern.MatchString(h.Tenant) || h.HolderSubject != p.Subject || h.CredentialDigest != digest(p.Credential) || h.Context.Purpose != Purpose || h.Context.DisclosurePolicy != DisclosurePolicy || h.Context.Expires <= n || h.Context.Expires > n+240 || !refPattern.MatchString(h.Context.TransactionRef) || !refPattern.MatchString(h.TransferToken) {
		return Upload{}, ErrConsent
	}
	material, status := p.Material(ctx)
	tx, e := p.State.Begin(ctx)
	if e != nil {
		return Upload{}, ErrState
	}
	defer p.State.Rollback(tx)
	who, e := p.Recipient(tx, h.Tenant)
	if e != nil || who.Account == "" || who.Label != h.Context.RecipientLabel || who.AIClient != h.Context.AIClient {
		return Upload{}, ErrConsent
	}
	verifier := hp.Verifier{ID: "cvera-" + h.Tenant, KID: p.KID, Key: p.VerifierKey, ResponseURI: p.Origin + "/mcp03/holder/submit", Allow: true}
	if h.Context.Verifier != verifier {
		return Upload{}, ErrConsent
	}
	r, e := p.State.Get(tx, "trust", s.stateKey)
	var saved sampleHolderState
	if e != nil || !r.Active || r.Subject != p.Subject || decode(r.Value, &saved) != nil || saved.Requests == nil || len(saved.Requests) > 1024 {
		return Upload{}, ErrState
	}
	retained, e := pt.RestoreState(saved.Snapshot)
	if e != nil {
		return Upload{}, ErrState
	}
	packet := p.Trust
	packet.Credential = p.Credential
	packet.Policy.ExpectedSubject = p.Subject
	packet.Policy.Now = n
	packet.Trust = material
	packet.Status = status
	input := hp.Input{Base: pv.Input{Credential: p.Credential, Policy: pv.Policy{Now: n, ExpectedSubject: p.Subject}}, Request: h.Context.SignedRequest, Verifiers: []hp.Verifier{verifier}, AllowFullDisclosure: true}
	evaluate := pt.BindEvaluator(packet, retained)
	remember := func() error {
		var err error
		saved.Snapshot, err = retained.Snapshot()
		if err != nil {
			return ErrState
		}
		r.Value, err = json.Marshal(saved)
		if err != nil {
			return ErrState
		}
		r.Expires = now.Add(30 * 24 * time.Hour)
		if p.Until.Before(r.Expires) {
			r.Expires = p.Until
		}
		if err = p.State.Put(tx, r); err != nil {
			return ErrState
		}
		if err = p.State.Commit(tx); err != nil {
			return ErrState
		}
		return nil
	}
	deny := func() (Upload, error) {
		if err := remember(); err != nil {
			return Upload{}, ErrState
		}
		return Upload{}, ErrConsent
	}
	checked := hp.EvaluateHolderWithEvaluator(input, evaluate)
	if checked.Authentication != "AUTHENTICATED" || checked.Authorization != "AUTHORIZED" || !checked.Base.Eligible {
		return deny()
	}
	parts := strings.Split(h.Context.SignedRequest, ".")
	if len(parts) != 3 {
		return deny()
	}
	payload, e := base64.RawURLEncoding.DecodeString(parts[1])
	if e != nil {
		return deny()
	}
	var request struct {
		State  string `json:"state"`
		Exp    int64  `json:"exp"`
		Client string `json:"client_id"`
	}
	if json.Unmarshal(payload, &request) != nil || request.State != commitment(h.Context, h.Tenant) || request.Exp != h.Context.Expires || request.Client != verifier.ID {
		return deny()
	}
	b, e := json.Marshal(h)
	if e != nil {
		return Upload{}, ErrState
	}
	inputHash := digest(string(b))
	requestHash := digest(h.Context.SignedRequest)
	cacheKey := "sample-release/" + requestHash
	cached, e := p.State.Get(tx, "holder_transfer", cacheKey)
	if e == nil {
		var old sampleRelease
		known, ok := saved.Requests[requestHash]
		if !cached.Active || cached.Subject != p.Subject || cached.RequestID != h.Context.TransactionRef || decode(cached.Value, &old) != nil || old.InputSHA256 != inputHash || !ok || known.InputSHA256 != inputHash {
			return Upload{}, ErrState
		}
		if err := remember(); err != nil {
			return Upload{}, ErrState
		}
		return old.Upload, nil // Original exact private result, never new authorization.
	}
	if e != cs.ErrNotFound {
		return Upload{}, ErrState
	}
	if _, used := saved.Requests[requestHash]; used {
		return Upload{}, ErrState
	} // Uncertain prior release: reconcile, do not re-sign.
	for key, old := range saved.Requests {
		if old.Expires < n-3600 {
			delete(saved.Requests, key)
		}
	}
	if len(saved.Requests) >= 1024 {
		return Upload{}, ErrBusy
	}
	input.Consent = &hp.Consent{Granted: true, Expires: h.Context.Expires, RequestHash: hp.Hash(h.Context.SignedRequest), CredentialHash: hp.Hash(p.Credential)}
	if input.Consent.Expires > n+120 {
		input.Consent.Expires = n + 120
	}
	presentation, _, e := hp.PresentWithEvaluator(input, p.Key, evaluate)
	if e != nil {
		return deny()
	}
	claims, e := claimsFrom(p.Credential)
	if e != nil {
		return Upload{}, ErrState
	}
	ticket, e := json.Marshal([]any{hp.Hash(h.Context.SignedRequest), hp.Hash(p.Credential), verifier.ID, query(), h.Context.Expires})
	if e != nil {
		return Upload{}, ErrState
	}
	view := preview{ID: digest(string(ticket)), Verifier: verifier.ID, Expires: h.Context.Expires, CredentialFingerprint: digest(p.Credential), Claims: claims, Scope: fullDisclosureScope, RequestHash: digest(h.Context.SignedRequest), Context: h.Context}
	raw, e := json.Marshal(view)
	if e != nil {
		return Upload{}, ErrState
	}
	upload := Upload{Presentation: presentation, Preview: string(raw), Receipt: NativeReceipt{Version: 1, Decision: "AUTHORIZED", TicketID: view.ID, PreviewSHA256: digest(string(raw)), AuthorizedAt: n}}
	saved.Snapshot, e = retained.Snapshot()
	if e != nil {
		return Upload{}, ErrState
	}
	saved.Requests[requestHash] = sampleRequest{InputSHA256: inputHash, Expires: h.Context.Expires}
	r.Value, e = json.Marshal(saved)
	if e != nil {
		return Upload{}, ErrState
	}
	r.Expires = now.Add(30 * 24 * time.Hour)
	if p.Until.Before(r.Expires) {
		r.Expires = p.Until
	}
	if e = p.State.Put(tx, r); e != nil {
		return Upload{}, ErrState
	}
	cacheValue, e := json.Marshal(sampleRelease{InputSHA256: inputHash, Upload: upload})
	if e != nil {
		return Upload{}, ErrState
	}
	if e = p.State.Put(tx, cs.Record{Kind: "holder_transfer", Key: cacheKey, Subject: p.Subject, RequestID: h.Context.TransactionRef, Active: true, Expires: time.Unix(h.Context.Expires, 0), Value: cacheValue}); e != nil {
		return Upload{}, ErrState
	}
	if e = p.State.Commit(tx); e != nil {
		return Upload{}, ErrState
	}
	return upload, nil
}

// ValidateState observes existing retained sample authorization state only.
func (s *SyntheticHolder) ValidateState(ctx context.Context) error {
	r, e := s.policy.State.Get(ctx, "trust", s.stateKey)
	var saved sampleHolderState
	if e != nil || !r.Active || r.Subject != s.policy.Subject || decode(r.Value, &saved) != nil || saved.Requests == nil || len(saved.Requests) > 1024 {
		return ErrState
	}
	retained, e := pt.RestoreState(saved.Snapshot)
	if e != nil {
		return ErrState
	}
	now := time.Now().Unix()
	packet := s.policy.Trust
	packet.Credential = s.policy.Credential
	packet.Policy.Now = now
	packet.Policy.ExpectedSubject = s.policy.Subject
	packet.Trust, packet.Status = s.policy.Material(ctx)
	result, e := pt.Verify(packet, retained)
	if e != nil || !result.Credential.Eligible || !result.Credential.Synthetic {
		return ErrFoundation
	}
	for requestHash, release := range saved.Requests {
		if !digestPattern.MatchString(requestHash) || !digestPattern.MatchString(release.InputSHA256) {
			return ErrState
		}
		if release.Expires <= now {
			continue
		}
		cache, e := s.policy.State.Get(ctx, "holder_transfer", "sample-release/"+requestHash)
		var value sampleRelease
		if e != nil || !cache.Active || cache.Subject != s.policy.Subject || decode(cache.Value, &value) != nil || value.InputSHA256 != release.InputSHA256 {
			return ErrState
		}
	}
	return nil
}
