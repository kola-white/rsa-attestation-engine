package presentationaccess

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"time"

	cs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorstate"
	hp "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/holderpresentation"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
	pv "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portableverify"
)

// Handoff is private holder material. Never return this object in an AI tool,
// put it in a URL, or log it. The caller must authenticate the holder through
// the existing account boundary before calling Select. OAuth verifier access
// does not authorize Select or give a client holder powers.
type Handoff struct {
	Contract         string  `json:"contract"`
	Context          Context `json:"context"`
	Tenant           string  `json:"tenant"`
	TransferToken    string  `json:"transferToken"`
	CredentialDigest string  `json:"credentialDigest"`
	HolderSubject    string  `json:"holderSubject"`
}
type transfer struct{ Tenant, TransactionRef, Holder, CredentialDigest string }
type proof struct{ Presentation, Credential, InputDigest string }
type privateReceipt struct {
	Account string
	Outcome Outcome
	Claims  json.RawMessage `json:"claims,omitempty"`
}
type Receipt struct {
	Contract string          `json:"contract"`
	Outcome  Outcome         `json:"outcome"`
	Claims   json.RawMessage `json:"issuerAssertedClaims,omitempty"`
}

func (s *Service) enter() (func(), error) {
	select {
	case s.gate <- struct{}{}:
		return func() { <-s.gate }, nil
	default:
		return nil, ErrBusy
	}
}

// Select accepts an immutable digest for a credential already bound to this
// authenticated holder by the existing issuance facts. It cannot import new
// roots, claim an arbitrary subject, issue a credential or grant issuer powers.
func (s *Service) Select(ctx context.Context, holder, ref, credentialDigest string) (Handoff, error) {
	if e := s.ready(ctx); e != nil {
		return Handoff{}, e
	}
	if holder == "" || len(holder) > 256 || !refPattern.MatchString(ref) || !digestPattern.MatchString(credentialDigest) {
		return Handoff{}, ErrUnavailable
	}
	leave, e := s.enter()
	if e != nil {
		return Handoff{}, e
	}
	defer leave()
	selection, e := s.cfg.Credential(ctx, holder, credentialDigest)
	if e != nil || selection.Subject != holder || selection.Digest != credentialDigest || selection.Synthetic != (s.cfg.Mode == Synthetic) {
		return Handoff{}, ErrConsent
	}
	tx, e := s.cfg.State.Begin(ctx)
	if e != nil {
		return Handoff{}, ErrState
	}
	defer s.cfg.State.Rollback(tx)
	if e = s.ready(tx); e != nil {
		return Handoff{}, e
	}
	r, e := s.cfg.State.Get(tx, "transaction", ref)
	var t Transaction
	if e != nil || !r.Active || decode(r.Value, &t) != nil || r.Subject != t.Tenant || r.RequestID != ref || t.Context.TransactionRef != ref {
		return Handoff{}, ErrUnavailable
	}
	if t.Context.Expires <= s.cfg.Now().Unix() {
		return Handoff{}, ErrExpired
	}
	if t.Stage == "HOLDER_SELECTED" && t.Holder == holder && t.CredentialDigest == credentialDigest {
		return s.handoff(t), nil
	}
	if t.Stage != "WAITING_FOR_HOLDER" {
		return Handoff{}, ErrConflict
	}
	token, e := reference()
	if e != nil {
		return Handoff{}, e
	}
	t.Holder = holder
	t.ExpectedSubject = selection.Subject
	t.CredentialDigest = credentialDigest
	t.TransferToken = token
	t.Stage = "HOLDER_SELECTED"
	b, e := json.Marshal(transfer{t.Tenant, ref, holder, credentialDigest})
	if e != nil {
		return Handoff{}, ErrState
	}
	if e = s.cfg.State.Put(tx, cs.Record{Kind: "holder_transfer", Key: digest(token), Subject: t.Tenant, RequestID: ref, Expires: time.Unix(t.Context.Expires, 0), Active: true, Value: b}); e != nil {
		return Handoff{}, ErrState
	}
	if e = s.save(tx, r, t); e != nil {
		return Handoff{}, e
	}
	if e = s.cfg.State.Commit(tx); e != nil {
		return Handoff{}, ErrState
	}
	return s.handoff(t), nil
}
func (s *Service) handoff(t Transaction) Handoff {
	return Handoff{Contract, t.Context, t.Tenant, t.TransferToken, t.CredentialDigest, t.ExpectedSubject}
}

func credentialFrom(presentation string) (string, error) {
	if len(presentation) == 0 || len(presentation) > maxProof {
		return "", ErrConsent
	}
	i := strings.LastIndexByte(presentation, '~')
	if i < 1 || i == len(presentation)-1 {
		return "", ErrConsent
	}
	return presentation[:i+1], nil
}
func claimsFrom(credential string) (json.RawMessage, error) {
	p := strings.Split(strings.TrimSuffix(credential, "~"), ".")
	if len(p) != 3 {
		return nil, ErrConsent
	}
	b, e := base64.RawURLEncoding.DecodeString(p[1])
	if e != nil || !json.Valid(b) {
		return nil, ErrConsent
	}
	return b, nil
}

type preview struct {
	ID                    string          `json:"id"`
	Verifier              string          `json:"verifier"`
	Expires               int64           `json:"expires"`
	CredentialFingerprint string          `json:"credentialFingerprint"`
	Claims                json.RawMessage `json:"claims"`
	Scope                 string          `json:"scope"`
	RequestHash           string          `json:"requestHash"`
	Context               Context         `json:"context"`
}

const fullDisclosureScope = "Entire signed employment credential, including subject and technical identifiers. No selective disclosure."

// This checks the local interaction receipt's binding, not whether a remote
// human clicked a button. The existing verifier continues to report human
// authorization as NOT_OBSERVABLE and verifies actual holder-key possession.
func (s *Service) validatePreview(t Transaction, u Upload, credential string) error {
	if len(u.Preview) > maxProof {
		return ErrConsent
	}
	var p preview
	if decode([]byte(u.Preview), &p) != nil {
		return ErrConsent
	}
	now := s.cfg.Now().Unix()
	r := u.Receipt
	if r.Version != 1 || r.Decision != "AUTHORIZED" || r.AuthorizedAt > now || r.AuthorizedAt < now-120 || r.PreviewSHA256 != digest(u.Preview) || !digestPattern.MatchString(p.ID) || r.TicketID != p.ID || p.Expires != t.Context.Expires || p.Expires <= now || p.Verifier != t.Context.Verifier.ID || p.CredentialFingerprint != t.CredentialDigest || p.RequestHash != digest(t.Context.SignedRequest) || p.Scope != fullDisclosureScope || p.Context != t.Context {
		return ErrConsent
	}
	// The existing native client derives its ticket from these same fields.
	ticket, e := json.Marshal([]any{hp.Hash(t.Context.SignedRequest), hp.Hash(credential), t.Context.Verifier.ID, query(), t.Context.Expires})
	if e != nil || p.ID != digest(string(ticket)) {
		return ErrConsent
	}
	claims, e := claimsFrom(credential)
	if e != nil {
		return e
	}
	var a, b map[string]any
	if json.Unmarshal(claims, &a) != nil || json.Unmarshal(p.Claims, &b) != nil || a == nil || !reflect.DeepEqual(a, b) {
		return ErrConsent
	}
	return nil
}

func (s *Service) trust(ctx context.Context) (cs.Record, *pt.State, error) {
	r, e := s.cfg.State.Get(ctx, "trust", profileKey(s.cfg.Trust))
	if e != nil || !r.Active {
		return r, nil, ErrState
	}
	st, e := pt.RestoreState(r.Value)
	if e != nil {
		return r, nil, ErrState
	}
	return r, st, nil
}
func (s *Service) retainTrust(ctx context.Context, r cs.Record, st *pt.State) error {
	b, e := st.Snapshot()
	if e != nil {
		return ErrState
	}
	r.Value = b
	r.Expires = s.cfg.Now().Add(30 * 24 * time.Hour)
	if e = s.cfg.State.Put(ctx, r); e != nil {
		return ErrState
	}
	return nil
}
func (s *Service) evaluate(t Transaction, raw, credential string, st *pt.State, material, status *pt.Artifact) (hp.Result, int64) {
	in := s.cfg.Trust
	in.Credential = credential
	in.Policy.ExpectedSubject = t.ExpectedSubject
	in.Policy.Now = s.cfg.Now().Unix()
	in.Trust = material
	in.Status = status
	base := pv.Input{Credential: credential, Policy: pv.Policy{Now: in.Policy.Now, ExpectedSubject: t.ExpectedSubject, MaxStatusAge: in.Policy.MaxStatusAge}}
	// Only server-generated, durably retained request claims register a nonce.
	parts := strings.Split(t.Context.SignedRequest, ".")
	var request struct {
		Nonce string `json:"nonce"`
	}
	if len(parts) == 3 {
		b, _ := base64.RawURLEncoding.DecodeString(parts[1])
		_ = json.Unmarshal(b, &request)
	}
	h := hp.Input{Base: base, Request: t.Context.SignedRequest, Verifiers: []hp.Verifier{t.Context.Verifier}, AllowFullDisclosure: true, Presentation: raw, Transaction: hp.Transaction{Verifier: t.Context.Verifier.ID, Nonce: request.Nonce, RequestHash: hp.Hash(t.Context.SignedRequest), Expires: t.Context.Expires}}
	evaluate := pt.BindEvaluator(in, st)
	if s.cfg.Mode == Genuine {
		evaluate = pt.BindGenuineEvaluator(in, st)
	}
	// The transaction row is the durable one-use ledger. This transient Store
	// performs the original engine's nonce check within that serialized action.
	return hp.VerifyWithEvaluator(h, hp.NewStore(), evaluate), in.Policy.Now
}
func accepted(r hp.Result) bool {
	return r.Overall == "ACCEPTED_SYNTHETIC_PRESENTATION" || r.Overall == "ACCEPTED_PRESENTATION"
}

// Submit uses a short-lived, holder-only transfer capability plus a valid
// holder-key proof. A network retry reconciles the same proof; a different proof
// cannot replace it. It returns no verification result or credential claims.
func (s *Service) Submit(ctx context.Context, token string, u Upload) (Submitted, error) {
	if e := s.ready(ctx); e != nil {
		return Submitted{}, e
	}
	if !refPattern.MatchString(token) {
		return Submitted{}, ErrConsent
	}
	credential, e := credentialFrom(u.Presentation)
	if e != nil {
		return Submitted{}, e
	}
	leave, e := s.enter()
	if e != nil {
		return Submitted{}, e
	}
	defer leave()
	material, status := s.cfg.Material(ctx)
	tx, e := s.cfg.State.Begin(ctx)
	if e != nil {
		return Submitted{}, ErrState
	}
	defer s.cfg.State.Rollback(tx)
	if e = s.ready(tx); e != nil {
		return Submitted{}, e
	}
	g, e := s.cfg.State.Get(tx, "holder_transfer", digest(token))
	var binding transfer
	if e != nil || decode(g.Value, &binding) != nil || g.Subject != binding.Tenant || g.RequestID != binding.TransactionRef {
		return Submitted{}, ErrConsent
	}
	r, t, e := s.load(tx, binding.Tenant, binding.TransactionRef)
	if e != nil {
		return Submitted{}, e
	}
	if t.Holder != binding.Holder || t.CredentialDigest != binding.CredentialDigest || digest(credential) != binding.CredentialDigest || t.TransferToken != token {
		return Submitted{}, ErrConsent
	}
	if t.Stage == "SUBMITTED" || t.Stage == "VERIFIED" {
		p, e := s.cfg.State.Get(tx, "presentation", t.PresentationRef)
		var old proof
		if t.Stage == "VERIFIED" {
			return Submitted{t.PresentationRef, t.Stage}, ErrConflict
		}
		if e != nil || decode(p.Value, &old) != nil || old.InputDigest != uploadDigest(u) {
			return Submitted{}, ErrConflict
		}
		return Submitted{t.PresentationRef, t.Stage}, nil
	}
	if !g.Active || t.Stage != "HOLDER_SELECTED" || t.Context.Expires <= s.cfg.Now().Unix() {
		return Submitted{}, ErrExpired
	}
	if recipient, e := s.cfg.Recipient(tx, t.Tenant); e != nil || recipient.Account != t.Account {
		return Submitted{}, ErrConsent
	}
	if e = s.validatePreview(t, u, credential); e != nil {
		return Submitted{}, e
	}
	trustRecord, trust, e := s.trust(tx)
	if e != nil {
		return Submitted{}, e
	}
	result, _ := s.evaluate(t, u.Presentation, credential, trust, material, status)
	if e = s.retainTrust(tx, trustRecord, trust); e != nil {
		return Submitted{}, e
	}
	if !accepted(result) {
		// Authenticated trust high-water marks survive an invalid presentation.
		if e = s.observe(tx, "PRESENTATION_DENIED", t.Tenant); e != nil {
			return Submitted{}, e
		}
		if e = s.cfg.State.Commit(tx); e != nil {
			return Submitted{}, ErrState
		}
		return Submitted{}, ErrConsent
	}
	ref, e := reference()
	if e != nil {
		return Submitted{}, e
	}
	b, e := json.Marshal(proof{u.Presentation, credential, uploadDigest(u)})
	if e != nil {
		return Submitted{}, ErrState
	}
	if e = s.cfg.State.Put(tx, cs.Record{Kind: "presentation", Key: ref, Subject: t.Tenant, RequestID: t.Context.TransactionRef, Expires: r.Expires, Active: true, Value: b}); e != nil {
		return Submitted{}, ErrState
	}
	if e = s.cfg.State.Invalidate(tx, "holder_transfer", digest(token)); e != nil {
		return Submitted{}, ErrState
	}
	t.Stage = "SUBMITTED"
	t.PresentationRef = ref
	if e = s.save(tx, r, t); e != nil {
		return Submitted{}, e
	}
	if e = s.observe(tx, "PRESENTATION_SUBMITTED", t.Tenant); e != nil {
		return Submitted{}, e
	}
	if e = s.cfg.State.Commit(tx); e != nil {
		return Submitted{}, ErrState
	}
	return Submitted{ref, t.Stage}, nil
}
func uploadDigest(u Upload) string { b, _ := json.Marshal(u); return digest(string(b)) }

// Verify is shared by API/MCP adapters and returns technical checks only.
// Committed repeats return the original point-in-time result, never a fresh
// current-status assertion. All positive output follows a successful commit.
func (s *Service) Verify(ctx context.Context, tenant, ref, presentationRef string) (Outcome, error) {
	if e := s.ready(ctx); e != nil {
		return Outcome{}, e
	}
	if !refPattern.MatchString(presentationRef) {
		return Outcome{}, ErrUnavailable
	}
	leave, e := s.enter()
	if e != nil {
		return Outcome{}, e
	}
	defer leave()
	material, status := s.cfg.Material(ctx)
	tx, e := s.cfg.State.Begin(ctx)
	if e != nil {
		return Outcome{}, ErrState
	}
	defer s.cfg.State.Rollback(tx)
	if e = s.ready(tx); e != nil {
		return Outcome{}, e
	}
	if e = s.authorized(tx, tenant); e != nil {
		return Outcome{}, e
	}
	r, t, e := s.load(tx, tenant, ref)
	if e != nil {
		return Outcome{}, e
	}
	if t.PresentationRef != presentationRef {
		return Outcome{}, ErrUnavailable
	}
	if t.Stage == "VERIFIED" && t.Outcome != nil {
		out := *t.Outcome
		out.Execution = "RECONCILED"
		return out, nil
	}
	if t.Stage != "SUBMITTED" {
		return Outcome{}, ErrConflict
	}
	if t.Context.Expires <= s.cfg.Now().Unix() {
		return Outcome{}, ErrExpired
	}
	p, e := s.cfg.State.Get(tx, "presentation", presentationRef)
	var held proof
	if e != nil || !p.Active || p.Subject != tenant || p.RequestID != ref || decode(p.Value, &held) != nil || digest(held.Credential) != t.CredentialDigest {
		return Outcome{}, ErrUnavailable
	}
	trustRecord, trust, e := s.trust(tx)
	if e != nil {
		return Outcome{}, e
	}
	result, evaluatedAt := s.evaluate(t, held.Presentation, held.Credential, trust, material, status)
	if e = s.retainTrust(tx, trustRecord, trust); e != nil {
		return Outcome{}, e
	}
	receiptRef, e := reference()
	if e != nil {
		return Outcome{}, e
	}
	out := Outcome{Contract: Contract, Synthetic: s.cfg.Mode == Synthetic, Execution: "PERFORMED", EvaluatedAt: evaluatedAt, PointInTime: true, Verification: result, ReceiptRef: receiptRef, ReceiptURL: strings.TrimRight(s.cfg.Portal, "/") + "/mcp03/receipt#" + receiptRef}
	var claims json.RawMessage
	if accepted(result) {
		claims, e = claimsFrom(held.Credential)
		if e != nil {
			return Outcome{}, e
		}
	}
	b, e := json.Marshal(privateReceipt{t.Account, out, claims})
	if e != nil {
		return Outcome{}, ErrState
	}
	if e = s.cfg.State.Put(tx, cs.Record{Kind: "receipt", Key: receiptRef, Subject: tenant, RequestID: ref, Expires: r.Expires, Active: true, Value: b}); e != nil {
		return Outcome{}, ErrState
	}
	t.Stage = "VERIFIED"
	t.ReceiptRef = receiptRef
	t.Outcome = &out
	t.TransferToken = ""
	if e = s.save(tx, r, t); e != nil {
		return Outcome{}, e
	}
	if e = s.cfg.State.Delete(tx, "presentation", presentationRef); e != nil {
		return Outcome{}, ErrState
	}
	event := "VERIFICATION_DENIED"
	if accepted(result) {
		event = "VERIFICATION_ACCEPTED"
	}
	if e = s.observe(tx, event, t.Tenant); e != nil {
		return Outcome{}, e
	}
	if e = s.cfg.State.Commit(tx); e != nil {
		return Outcome{}, ErrState
	}
	return out, nil
}

// PrivateReceipt requires the authenticated recipient account, not possession
// of a reference or the OAuth AI client's bearer token.
func (s *Service) PrivateReceipt(ctx context.Context, account, ref string) (Receipt, error) {
	if account == "" || !refPattern.MatchString(ref) {
		return Receipt{}, ErrUnavailable
	}
	r, e := s.cfg.State.Get(ctx, "receipt", ref)
	var p privateReceipt
	if e != nil || !r.Active || decode(r.Value, &p) != nil || p.Account != account {
		return Receipt{}, ErrUnavailable
	}
	return Receipt{Contract, p.Outcome, p.Claims}, nil
}
