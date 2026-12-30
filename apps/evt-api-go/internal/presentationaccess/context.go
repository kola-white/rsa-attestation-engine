// Package presentationaccess supplies the shared authorized presentation
// workflow. HTTP/MCP adapters do not implement verification or issuer policy.
package presentationaccess

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	cs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorstate"
	hp "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/holderpresentation"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
)

const Contract = "cvera.mcp03.presentation-access.v1"
const Purpose = "CONSENTED_ROLE_VERIFICATION"
const DisclosurePolicy = "Full credential to Cvera for verification; technical checks to the AI client; authorized role context in the recipient's private receipt."
const Synthetic = "SYNTHETIC"
const Genuine = "GENUINE"
const maxProof = 512 << 10

var (
	ErrUnavailable     = errors.New("TRANSACTION_UNAVAILABLE")
	ErrState           = errors.New("STATE_UNAVAILABLE: reconcile the operation; do not reset replay state")
	ErrExpired         = errors.New("TRANSACTION_EXPIRED: create a new request with a new idempotency key")
	ErrConsent         = errors.New("PRESENTATION_NOT_AUTHORIZED")
	ErrConflict        = errors.New("OPERATION_CONFLICT")
	ErrBusy            = errors.New("BUSY: reconcile earlier calls before retrying")
	ErrFoundation      = errors.New("GENUINE_FOUNDATION_NOT_READY")
	ErrAccess          = errors.New("ACTIVE_CONNECTION_REQUIRED")
	refPattern         = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	digestPattern      = regexp.MustCompile(`^[a-f0-9]{64}$`)
	idempotencyPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
)

type Recipient struct{ Account, Label, AIClient string }
type Selection struct {
	Subject, Digest string
	Synthetic       bool
}
type Config struct {
	OperationGate                         chan struct{} // Trusted process-wide gate; never an HTTP/tool input.
	Origin, Portal, Mode, Generation, KID string
	ReferenceKey                          []byte
	Signer                                *rsa.PrivateKey
	SignerFrom, SignerUntil               time.Time
	State                                 cs.Store
	Trust                                 pt.Input
	Material                              func(context.Context) (*pt.Artifact, *pt.Artifact)
	Recipient                             func(context.Context, string) (Recipient, error)
	Credential                            func(context.Context, string, string) (Selection, error)
	GenuineReady                          func(context.Context) bool
	Authorize                             func(context.Context, string) bool
	Observe                               func(context.Context, string, string, time.Time) error
	Now                                   func() time.Time // Synthetic test seam only; genuine time cannot be configured.
}
type Service struct {
	cfg       Config
	gate      chan struct{}
	publicPEM string
}
type Context struct {
	TransactionRef   string      `json:"transactionRef"`
	Purpose          string      `json:"purpose"`
	RecipientLabel   string      `json:"recipient"`
	AIClient         string      `json:"aiClient"`
	DisclosurePolicy string      `json:"disclosurePolicy"`
	Expires          int64       `json:"expires"`
	SignedRequest    string      `json:"signedRequest"`
	Verifier         hp.Verifier `json:"verifier"`
}
type Transaction struct {
	Context                                                                                                     Context `json:"context"`
	Tenant, Account, InputDigest, Stage, Holder, CredentialDigest, ExpectedSubject, PresentationRef, ReceiptRef string
	TransferToken                                                                                               string
	Outcome                                                                                                     *Outcome `json:"outcome,omitempty"`
}
type Created struct {
	Synthetic       bool   `json:"synthetic,omitempty"`
	Participant     string `json:"participant,omitempty"`
	Notice          string `json:"notice,omitempty"`
	Contract        string `json:"contract"`
	TransactionRef  string `json:"transactionRef"`
	HolderURL       string `json:"holderURL"`
	Expires         int64  `json:"expires"`
	Status          string `json:"status"`
	PresentationRef string `json:"presentationRef,omitempty"`
}
type NativeReceipt struct {
	Version       int    `json:"version"`
	Decision      string `json:"decision"`
	TicketID      string `json:"ticketId"`
	PreviewSHA256 string `json:"previewSHA256"`
	AuthorizedAt  int64  `json:"authorizedAt"`
}
type Upload struct {
	Presentation string        `json:"presentation"`
	Preview      string        `json:"preview"`
	Receipt      NativeReceipt `json:"receipt"`
}
type Submitted struct {
	PresentationRef string `json:"presentationRef"`
	Status          string `json:"status"`
}
type Outcome struct {
	Contract     string    `json:"contract"`
	Synthetic    bool      `json:"synthetic"`
	Execution    string    `json:"execution"`
	EvaluatedAt  int64     `json:"evaluatedAt"`
	PointInTime  bool      `json:"pointInTime"`
	Verification hp.Result `json:"verification"`
	ReceiptRef   string    `json:"receiptRef"`
	ReceiptURL   string    `json:"receiptURL"`
}

func New(c Config) (*Service, error) {
	u, e := url.Parse(c.Origin)
	p, pe := url.Parse(c.Portal)
	if e != nil || pe != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || p.Scheme != "https" || p.Host == "" || p.User != nil || p.RawQuery != "" || p.Fragment != "" || !strings.HasPrefix(p.Path, "/") && p.Path != "" {
		return nil, ErrState
	}
	if (c.Mode != Synthetic && c.Mode != Genuine) || len(c.ReferenceKey) != 32 || len(c.Generation) < 16 || c.State == nil || c.Signer == nil || c.Signer.N == nil || c.Signer.N.BitLen() < 3072 || c.Signer.E != 65537 || len(c.KID) == 0 || len(c.KID) > 128 || c.Recipient == nil || c.Credential == nil || c.Material == nil {
		return nil, ErrState
	}
	if c.Trust.Anchor.Synthetic != (c.Mode == Synthetic) || c.Trust.Policy.AllowSynthetic != (c.Mode == Synthetic) {
		return nil, ErrFoundation
	}
	if c.Mode == Genuine && (c.Now != nil || c.GenuineReady == nil || c.Trust.Anchor.ValidFrom == nil || c.Trust.Anchor.ValidUntil == nil) {
		return nil, ErrFoundation
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	// Construct private history/withdrawal routes even after request-key expiry.
	// Every positive request/verification checks the actual window in ready.
	if c.SignerFrom.IsZero() || !c.SignerUntil.After(c.SignerFrom) {
		return nil, ErrState
	}
	pub, e := x509.MarshalPKIXPublicKey(&c.Signer.PublicKey)
	if e != nil {
		return nil, ErrState
	}
	gate := c.OperationGate
	if gate == nil {
		gate = make(chan struct{}, 1)
	}
	if cap(gate) != 1 {
		return nil, ErrState
	}
	return &Service{c, gate, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}))}, nil
}
func (s *Service) ready(ctx context.Context) error {
	// A hosted synthetic workflow may supply the same protected operational
	// gate. Check it inside its native transaction too; synthetic trust never
	// exempts persistent production operations from a withdrawn foundation.
	if s.cfg.GenuineReady != nil && !s.cfg.GenuineReady(ctx) {
		return ErrFoundation
	}
	now := s.cfg.Now()
	if now.Before(s.cfg.SignerFrom) || !now.Before(s.cfg.SignerUntil) {
		return ErrFoundation
	}
	if s.cfg.Mode == Genuine && (now.Unix() < *s.cfg.Trust.Anchor.ValidFrom || now.Unix() >= *s.cfg.Trust.Anchor.ValidUntil) {
		return ErrFoundation
	}
	return nil
}
func (s *Service) authorized(ctx context.Context, tenant string) error {
	if s.cfg.Authorize == nil {
		if s.cfg.Mode == Synthetic {
			return nil
		}
		return ErrAccess
	}
	if !s.cfg.Authorize(ctx, tenant) {
		return ErrAccess
	}
	return nil
}
func digest(v string) string { h := sha256.Sum256([]byte(v)); return hex.EncodeToString(h[:]) }
func reference() (string, error) {
	b := make([]byte, 32)
	if _, e := io.ReadFull(rand.Reader, b); e != nil {
		return "", ErrState
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func decode(raw []byte, v any) error {
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		return ErrState
	}
	return nil
}
func profileKey(t pt.Input) string {
	// Synthetic/genuine and different operator-installed keys never share a
	// cache namespace. Raising version floors does not discard retained history.
	b, _ := json.Marshal(struct {
		Anchor                     pt.Anchor
		Issuer, URI, AuthorityMode string
		AllowSynthetic             bool
	}{t.Anchor, t.Policy.Issuer, t.Policy.TrustURI, t.Policy.AuthorityMode, t.Policy.AllowSynthetic})
	return hp.Hash("cvera.mcp03.trust.v1/" + string(b))
}

// ProfileStateKey identifies operator-initialized trusted state. No request can
// initialize missing state; an empty snapshot is not a recovery operation.
func ProfileStateKey(t pt.Input) string { return profileKey(t) }
func (s *Service) transactionRef(tenant, id string) string {
	m := hmac.New(sha256.New, s.cfg.ReferenceKey)
	_, _ = m.Write([]byte("cvera.mcp03.transaction.v1\x00" + s.cfg.Generation + "\x00" + tenant + "\x00" + id))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}
func commitment(c Context, tenant string) string {
	return hp.Hash("cvera.mcp03.context.v1|" + digest(c.TransactionRef) + "|" + digest(tenant) + "|" + digest(c.Purpose) + "|" + digest(c.RecipientLabel) + "|" + digest(c.AIClient) + "|" + digest(c.DisclosurePolicy))
}
func query() map[string]any {
	return map[string]any{"credentials": []any{map[string]any{"format": "dc+sd-jwt", "id": "employment", "meta": map[string]any{"vct_values": []string{hp.VCT}}, "require_cryptographic_holder_binding": true}}}
}
func (s *Service) newContext(tenant, ref string, who Recipient) (Context, error) {
	now := s.cfg.Now()
	expires := now.Add(4 * time.Minute)
	if expires.After(s.cfg.SignerUntil) {
		expires = s.cfg.SignerUntil
	}
	verifier := hp.Verifier{ID: "cvera-" + tenant, KID: s.cfg.KID, Key: s.publicPEM, ResponseURI: s.cfg.Origin + "/mcp03/holder/submit", Allow: true}
	c := Context{TransactionRef: ref, Purpose: Purpose, RecipientLabel: who.Label, AIClient: who.AIClient, DisclosurePolicy: DisclosurePolicy, Expires: expires.Unix(), Verifier: verifier}
	nonce, e := reference()
	if e != nil {
		return c, e
	}
	t := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"iss": verifier.ID, "client_id": verifier.ID, "aud": "https://self-issued.me/v2", "iat": now.Unix(), "exp": c.Expires, "response_type": "vp_token", "response_mode": "direct_post", "response_uri": verifier.ResponseURI, "nonce": nonce, "state": commitment(c, tenant), "dcql_query": query()})
	t.Header["typ"] = "oauth-authz-req+jwt"
	t.Header["kid"] = s.cfg.KID
	c.SignedRequest, e = t.SignedString(s.cfg.Signer)
	if e != nil {
		return Context{}, ErrState
	}
	return c, nil
}
func (s *Service) load(ctx context.Context, tenant, ref string) (cs.Record, Transaction, error) {
	if !refPattern.MatchString(tenant) || !refPattern.MatchString(ref) {
		return cs.Record{}, Transaction{}, ErrUnavailable
	}
	r, e := s.cfg.State.Get(ctx, "transaction", ref)
	var t Transaction
	if e != nil && !errors.Is(e, cs.ErrNotFound) {
		return r, t, ErrState
	}
	if e != nil || !r.Active || decode(r.Value, &t) != nil || t.Tenant != tenant || r.Subject != tenant || t.Context.TransactionRef != ref {
		return r, t, ErrUnavailable
	}
	return r, t, nil
}
func (s *Service) save(ctx context.Context, r cs.Record, t Transaction) error {
	b, e := json.Marshal(t)
	if e != nil {
		return ErrState
	}
	r.Value = b
	if e = s.cfg.State.Put(ctx, r); e != nil {
		return ErrState
	}
	return nil
}
func (s *Service) Create(ctx context.Context, tenant, idempotency, purpose string) (Created, error) {
	if e := s.ready(ctx); e != nil {
		return Created{}, e
	}
	if !refPattern.MatchString(tenant) || !idempotencyPattern.MatchString(idempotency) || purpose != Purpose {
		return Created{}, ErrUnavailable
	}
	tx, e := s.cfg.State.Begin(ctx)
	if e != nil {
		return Created{}, ErrState
	}
	defer s.cfg.State.Rollback(tx)
	if e = s.ready(tx); e != nil {
		return Created{}, e
	}
	if e = s.authorized(tx, tenant); e != nil {
		return Created{}, e
	}
	ref := s.transactionRef(tenant, idempotency)
	input := digest(purpose)
	r, e := s.cfg.State.Get(tx, "transaction", ref)
	var t Transaction
	if e == nil {
		if decode(r.Value, &t) != nil || t.Tenant != tenant || t.InputDigest != input {
			return Created{}, ErrConflict
		}
		if t.Context.Expires <= s.cfg.Now().Unix() {
			return Created{}, ErrExpired
		}
		return s.created(t), nil
	}
	if !errors.Is(e, cs.ErrNotFound) {
		return Created{}, ErrState
	}
	who, e := s.cfg.Recipient(tx, tenant)
	if e != nil || who.Account == "" || who.Label == "" || len(who.Label) > 256 || who.AIClient == "" || len(who.AIClient) > 256 {
		return Created{}, ErrUnavailable
	}
	c, e := s.newContext(tenant, ref, who)
	if e != nil {
		return Created{}, e
	}
	t = Transaction{Context: c, Tenant: tenant, Account: who.Account, InputDigest: input, Stage: "WAITING_FOR_HOLDER"}
	r = cs.Record{Kind: "transaction", Key: ref, Subject: tenant, RequestID: ref, Active: true, Expires: s.cfg.Now().Add(24 * time.Hour)}
	if e = s.save(tx, r, t); e != nil {
		return Created{}, e
	}
	if e = s.observe(tx, "REQUEST_CREATED", tenant); e != nil {
		return Created{}, e
	}
	if e = s.cfg.State.Commit(tx); e != nil {
		return Created{}, ErrState
	}
	return s.created(t), nil
}

func (s *Service) observe(ctx context.Context, event, tenant string) error {
	if s.cfg.Observe != nil {
		if e := s.cfg.Observe(ctx, event, tenant, s.cfg.Now()); e != nil {
			if errors.Is(e, ErrBusy) {
				return ErrBusy
			}
			return ErrState
		}
	}
	return nil
}
func (s *Service) created(t Transaction) Created {
	return Created{Contract: Contract, TransactionRef: t.Context.TransactionRef, HolderURL: strings.TrimRight(s.cfg.Portal, "/") + "/mcp03/holder#" + t.Context.TransactionRef, Expires: t.Context.Expires, Status: t.Stage, PresentationRef: t.PresentationRef}
}
func (s *Service) Status(ctx context.Context, tenant, ref string) (Created, error) {
	tx, e := s.cfg.State.Begin(ctx)
	if e != nil {
		return Created{}, ErrState
	}
	defer s.cfg.State.Rollback(tx)
	if e = s.authorized(tx, tenant); e != nil {
		return Created{}, e
	}
	_, t, e := s.load(tx, tenant, ref)
	if e != nil {
		return Created{}, e
	}
	return s.created(t), nil
}

// OperationGate is shared only by trusted in-process services.
func (s *Service) OperationGate() chan struct{} { return s.gate }
