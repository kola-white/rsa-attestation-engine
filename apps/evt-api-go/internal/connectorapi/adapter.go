// Package connectorapi exposes one authorized workflow through MCP and HTTP.
// It has no verifier implementation, issuer permissions or holder-consent tool.
package connectorapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	ca "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorauth"
	cp "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorprincipal"
	pa "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/presentationaccess"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/time/rate"
)

type Workflow interface {
	Create(context.Context, string, string, string) (pa.Created, error)
	Status(context.Context, string, string) (pa.Created, error)
	Verify(context.Context, string, string, string) (pa.Outcome, error)
}
type Config struct {
	Origin         string
	AllowedOrigins []string
	Version        string // Build provenance, not a caller-supplied version.
	Workflow       Workflow
	TokenVerifier  auth.TokenVerifier
}
type CreateArgs struct {
	IdempotencyKey string `json:"idempotencyKey" jsonschema:"Unique opaque key (16–128 URL-safe characters); reuse only to reconcile this same request"`
	Purpose        string `json:"purpose" jsonschema:"Must be CONSENTED_ROLE_VERIFICATION; technical credential checks, never an employment decision"`
}
type StatusArgs struct {
	TransactionRef string `json:"transactionRef" jsonschema:"Opaque reference returned by create_verification_request"`
}
type VerifyArgs struct {
	TransactionRef  string `json:"transactionRef" jsonschema:"Opaque request reference"`
	PresentationRef string `json:"presentationRef" jsonschema:"Reference returned by get_verification_request after the holder's private disclosure; never raw credential contents"`
}
type budget struct {
	limiter *rate.Limiter
	seen    time.Time
}
type Adapter struct {
	cfg     Config
	host    string
	server  *mcp.Server
	handler http.Handler
	global  *rate.Limiter
	mu      sync.Mutex
	clients map[string]budget
}

// New constructs handlers only. It does not listen, migrate, initialize trust,
// register accounts, enable external access or activate genuine verification.
func New(c Config) (*Adapter, error) {
	u, e := url.Parse(c.Origin)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || c.Workflow == nil || c.TokenVerifier == nil || c.Version == "" {
		return nil, errors.New("connector configuration unavailable")
	}
	for _, v := range c.AllowedOrigins {
		p, e := url.Parse(v)
		if e != nil || p.Scheme != "https" || p.Host == "" || p.User != nil || p.Path != "" || p.RawQuery != "" || p.Fragment != "" {
			return nil, errors.New("invalid connector origin")
		}
	}
	a := &Adapter{cfg: c, host: u.Host, global: rate.NewLimiter(2, 16), clients: make(map[string]budget)}
	a.server = mcp.NewServer(&mcp.Implementation{Name: "cvera", Version: c.Version}, &mcp.ServerOptions{Instructions: "Cvera verifies credential integrity, authority, status and holder proof at a stated time. It does not decide employment suitability, rank people or make hiring decisions. Request references are not holder authority. A genuine holder must separately authorize full credential disclosure through Cvera's private channel. An explicitly labeled synthetic demonstration uses an automated sample participant instead: check its request state, then verify the returned presentation reference. Synthetic results never establish a real person's role or human approval. Do not invent a holder link when none is returned. Tool results contain technical checks only; authorized role context is in the recipient's authenticated private receipt. Reconciled results describe the original evaluation time. Never ask users to paste credentials, keys, evidence or private transfer material into this conversation."})
	no := false
	mcp.AddTool(a.server, &mcp.Tool{Name: "create_verification_request", Description: "Create a role-credential verification request. Give a genuine holder the returned Cvera link. For an explicitly labeled synthetic demonstration, the sample participant responds automatically; check the request state. This does not obtain human consent or issue credentials.", Annotations: &mcp.ToolAnnotations{DestructiveHint: &no, IdempotentHint: true, OpenWorldHint: &no}}, a.create)
	mcp.AddTool(a.server, &mcp.Tool{Name: "get_verification_request", Description: "Check whether the holder has privately submitted a presentation; returns references and workflow state only.", Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, DestructiveHint: &no, IdempotentHint: true, OpenWorldHint: &no}}, a.status)
	mcp.AddTool(a.server, &mcp.Tool{Name: "verify_presentation", Description: "Verify the holder-authorized presentation reference using Cvera's existing independent verification engine. Produces point-in-time technical checks and an authenticated private receipt link. Repeats reconcile the original result.", Annotations: &mcp.ToolAnnotations{DestructiveHint: &no, IdempotentHint: true, OpenWorldHint: &no}}, a.verify)
	stream := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return a.server }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, MaxRequestBodyBytes: 8192, PropagateRequestCancellation: true})
	a.handler = a.protect(stream)
	return a, nil
}
func (a *Adapter) Register(mux *http.ServeMux) {
	mux.Handle("/mcp", a.handler)
	// These API endpoints belong to the same logical protected resource /mcp.
	// An ordinary application uses the same OAuth scopes and tenant binding.
	mux.Handle("/mcp03/api/create", a.protect(http.HandlerFunc(a.httpCreate)))
	mux.Handle("/mcp03/api/status", a.protect(http.HandlerFunc(a.httpStatus)))
	mux.Handle("/mcp03/api/verify", a.protect(http.HandlerFunc(a.httpVerify)))
}
func (a *Adapter) protect(next http.Handler) http.Handler {
	limited := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := auth.TokenInfoFromContext(r.Context())
		if info == nil || info.UserID == "" {
			http.Error(w, "UNAUTHORIZED", 401)
			return
		}
		a.mu.Lock()
		now := time.Now()
		b, ok := a.clients[info.UserID]
		if !ok {
			for k, v := range a.clients {
				if now.Sub(v.seen) > 10*time.Minute {
					delete(a.clients, k)
				}
			}
			if len(a.clients) >= 1024 {
				a.mu.Unlock()
				http.Error(w, "CAPACITY_UNAVAILABLE", 503)
				return
			}
			b = budget{limiter: rate.NewLimiter(rate.Every(6*time.Second), 10)}
		}
		b.seen = now
		a.clients[info.UserID] = b
		allowed := b.limiter.Allow()
		a.mu.Unlock()
		if !allowed {
			w.Header().Set("Retry-After", "6")
			http.Error(w, "RATE_LIMITED", 429)
			return
		}
		next.ServeHTTP(w, r)
	})
	secured := auth.RequireBearerToken(a.cfg.TokenVerifier, &auth.RequireBearerTokenOptions{Scopes: []string{ca.VerifyScope}, ResourceMetadataURL: a.cfg.Origin + "/.well-known/oauth-protected-resource/mcp"})(limited)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if r.Host != a.host || r.URL.RawQuery != "" || len(r.Header.Values("Authorization")) > 1 {
			http.Error(w, "REQUEST_NOT_ALLOWED", 400)
			return
		}
		origin := r.Header.Get("Origin")
		if origin != "" && origin != a.cfg.Origin && !slices.Contains(a.cfg.AllowedOrigins, origin) {
			http.Error(w, "ORIGIN_NOT_ALLOWED", 403)
			return
		}
		if !a.global.Allow() {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "RATE_LIMITED", 429)
			return
		}
		if origin != "" {
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Expose-Headers", "WWW-Authenticate")
		}
		// CORS preflight is not authorization and never reaches a tool.
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, MCP-Protocol-Version")
			w.WriteHeader(204)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		secured.ServeHTTP(w, r)
	})
}
func principal(info *auth.TokenInfo, scope string) (string, error) {
	if info == nil || info.UserID == "" || !info.Expiration.After(time.Now()) || !slices.Contains(info.Scopes, ca.VerifyScope) || !slices.Contains(info.Scopes, scope) {
		return "", errors.New("INSUFFICIENT_AUTHORIZATION")
	}
	return info.UserID, nil
}
func checked(ctx context.Context, info *auth.TokenInfo) context.Context {
	if info == nil {
		return ctx
	}
	check, _ := info.Extra["revalidate"].(func(context.Context) bool)
	return cp.WithCheck(ctx, info.UserID, check)
}
func (a *Adapter) create(ctx context.Context, r *mcp.CallToolRequest, in CreateArgs) (*mcp.CallToolResult, pa.Created, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var info *auth.TokenInfo
	if r != nil && r.Extra != nil {
		info = r.Extra.TokenInfo
	}
	tenant, e := principal(info, ca.TransactionScope)
	if e != nil {
		return nil, pa.Created{}, e
	}
	out, e := a.cfg.Workflow.Create(checked(ctx, info), tenant, in.IdempotencyKey, in.Purpose)
	return nil, out, safeError(e)
}
func (a *Adapter) status(ctx context.Context, r *mcp.CallToolRequest, in StatusArgs) (*mcp.CallToolResult, pa.Created, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var info *auth.TokenInfo
	if r != nil && r.Extra != nil {
		info = r.Extra.TokenInfo
	}
	tenant, e := principal(info, ca.VerifyScope)
	if e != nil {
		return nil, pa.Created{}, e
	}
	out, e := a.cfg.Workflow.Status(checked(ctx, info), tenant, in.TransactionRef)
	return nil, out, safeError(e)
}
func (a *Adapter) verify(ctx context.Context, r *mcp.CallToolRequest, in VerifyArgs) (*mcp.CallToolResult, pa.Outcome, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var info *auth.TokenInfo
	if r != nil && r.Extra != nil {
		info = r.Extra.TokenInfo
	}
	tenant, e := principal(info, ca.VerifyScope)
	if e != nil {
		return nil, pa.Outcome{}, e
	}
	out, e := a.cfg.Workflow.Verify(checked(ctx, info), tenant, in.TransactionRef, in.PresentationRef)
	return nil, out, safeError(e)
}
func safeError(e error) error {
	if e == nil {
		return nil
	}
	for _, known := range []error{pa.ErrUnavailable, pa.ErrState, pa.ErrExpired, pa.ErrConsent, pa.ErrConflict, pa.ErrBusy, pa.ErrFoundation, pa.ErrAccess} {
		if errors.Is(e, known) {
			return known
		}
	}
	return errors.New("SERVICE_UNAVAILABLE")
}
func read(w http.ResponseWriter, r *http.Request, v any) bool {
	if r.Method != http.MethodPost {
		http.Error(w, "METHOD_NOT_ALLOWED", 405)
		return false
	}
	if r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "JSON_REQUIRED", 415)
		return false
	}
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		http.Error(w, "INVALID_REQUEST", 400)
		return false
	}
	return true
}
func write(w http.ResponseWriter, v any, e error) {
	w.Header().Set("Content-Type", "application/json")
	if e != nil {
		code := 400
		if errors.Is(e, pa.ErrState) {
			code = 503
		}
		if errors.Is(e, pa.ErrAccess) {
			code = 403
		}
		if errors.Is(e, pa.ErrBusy) {
			code = 429
		}
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": safeError(e).Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(v)
}
func (a *Adapter) httpCreate(w http.ResponseWriter, r *http.Request) {
	var in CreateArgs
	if !read(w, r, &in) {
		return
	}
	tenant, e := principal(auth.TokenInfoFromContext(r.Context()), ca.TransactionScope)
	if e != nil {
		http.Error(w, "INSUFFICIENT_AUTHORIZATION", 403)
		return
	}
	out, e := a.cfg.Workflow.Create(checked(r.Context(), auth.TokenInfoFromContext(r.Context())), tenant, in.IdempotencyKey, in.Purpose)
	write(w, out, e)
}
func (a *Adapter) httpStatus(w http.ResponseWriter, r *http.Request) {
	var in StatusArgs
	if !read(w, r, &in) {
		return
	}
	tenant, e := principal(auth.TokenInfoFromContext(r.Context()), ca.VerifyScope)
	if e != nil {
		http.Error(w, "INSUFFICIENT_AUTHORIZATION", 403)
		return
	}
	out, e := a.cfg.Workflow.Status(checked(r.Context(), auth.TokenInfoFromContext(r.Context())), tenant, in.TransactionRef)
	write(w, out, e)
}
func (a *Adapter) httpVerify(w http.ResponseWriter, r *http.Request) {
	var in VerifyArgs
	if !read(w, r, &in) {
		return
	}
	tenant, e := principal(auth.TokenInfoFromContext(r.Context()), ca.VerifyScope)
	if e != nil {
		http.Error(w, "INSUFFICIENT_AUTHORIZATION", 403)
		return
	}
	out, e := a.cfg.Workflow.Verify(checked(r.Context(), auth.TokenInfoFromContext(r.Context())), tenant, in.TransactionRef, in.PresentationRef)
	write(w, out, e)
}
