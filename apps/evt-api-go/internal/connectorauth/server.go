package connectorauth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	cs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorstate"
	ma "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/ory/fosite"
	"github.com/ory/fosite/compose"
	"golang.org/x/time/rate"
)

const VerifyScope = "cvera:verify"
const TransactionScope = "cvera:transactions"
const prefix = "/mcp03/oauth"
const cookieName = "__Host-cvera-mcp-link"

var ErrConnectionUnavailable = errors.New("CONNECTION_UNAVAILABLE")

type Config struct {
	Origin, Resource, LoginURL string
	Secret                     []byte
	State                      cs.Store
	RegisteredClients          []RegisteredClient
	// Browser identity is obtained from the existing active login session. A
	// connector token, query parameter or tool argument cannot establish it.
	BrowserAccount         func(*http.Request) (string, error)
	AccountActive          func(context.Context, string) bool
	AllowLoopbackRedirects bool // Trusted local integration-test/native-client policy only.
}
type Server struct {
	cfg               Config
	store             *OAuthStore
	provider          fosite.OAuth2Provider
	limit             *rate.Limiter
	registrationLimit *rate.Limiter
}
type Integration struct {
	Tenant  string `json:"tenant"`
	Account string `json:"account"`
	Client  string `json:"client"`
}
type pending struct{ Query, Account, CSRF string }

func New(cfg Config) (*Server, error) {
	u, e := url.Parse(cfg.Origin)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || cfg.Resource != cfg.Origin+"/mcp" || len(cfg.Secret) < 32 || cfg.State == nil || cfg.BrowserAccount == nil || cfg.AccountActive == nil {
		return nil, cs.ErrUnavailable
	}
	login, e := url.Parse(cfg.LoginURL)
	if e != nil || login.Scheme != "https" || login.Host == "" || login.User != nil || login.Fragment != "" {
		return nil, cs.ErrUnavailable
	}
	if ValidateRegisteredClients(cfg.RegisteredClients) != nil {
		return nil, cs.ErrUnavailable
	}
	registered := make(map[string]RegisteredClient, len(cfg.RegisteredClients))
	for _, c := range cfg.RegisteredClients {
		if c.ID == base64.RawURLEncoding.EncodeToString(cfg.Secret) {
			return nil, cs.ErrUnavailable
		}
		c.RedirectURIs = append([]string(nil), c.RedirectURIs...)
		registered[c.ID] = c
	}
	s := &Server{cfg: cfg, store: &OAuthStore{State: cfg.State, registered: registered, resource: cfg.Resource}, limit: rate.NewLimiter(4, 32), registrationLimit: rate.NewLimiter(rate.Every(time.Minute), 4)}
	f := &fosite.Config{GlobalSecret: append([]byte(nil), cfg.Secret...), AccessTokenLifespan: time.Hour, AuthorizeCodeLifespan: 2 * time.Minute, RefreshTokenLifespan: 30 * 24 * time.Hour, EnforcePKCE: true, EnforcePKCEForPublicClients: true, EnablePKCEPlainChallengeMethod: false, MinParameterEntropy: 16, TokenEntropy: 32, RefreshTokenScopes: []string{"offline_access"}, ScopeStrategy: fosite.ExactScopeStrategy, AudienceMatchingStrategy: fosite.ExactAudienceMatchingStrategy, SendDebugMessagesToClients: false}
	// Only the advertised public-client "none" method is installed. Do not
	// dispatch to the SDK's optional JWT/JWK authentication strategy, even if a
	// future caller were to omit the HTTP parameter whitelist.
	f.ClientAuthenticationStrategy = s.publicClient
	s.provider = compose.Compose(f, s.store, compose.NewOAuth2HMACStrategy(f), compose.OAuth2AuthorizeExplicitFactory, compose.OAuth2RefreshTokenGrantFactory, compose.OAuth2PKCEFactory, compose.OAuth2TokenIntrospectionFactory, compose.OAuth2TokenRevocationFactory)
	return s, nil
}
func (s *Server) publicClient(ctx context.Context, r *http.Request, form url.Values) (fosite.Client, error) {
	if len(r.Header.Values("Authorization")) != 0 || len(form["client_id"]) != 1 || len(form.Get("client_id")) != 43 {
		return nil, fosite.ErrInvalidClient
	}
	for _, name := range []string{"client_assertion", "client_assertion_type", "client_secret", "jwks", "jwks_uri", "request", "request_uri"} {
		if _, ok := form[name]; ok {
			return nil, fosite.ErrInvalidClient
		}
	}
	client, e := s.store.GetClient(ctx, form.Get("client_id"))
	if e != nil || !client.IsPublic() {
		return nil, fosite.ErrInvalidClient
	}
	return client, nil
}
func (s *Server) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", s.metadata)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", s.resourceMetadata)
	mux.HandleFunc("POST "+prefix+"/register", s.register)
	mux.HandleFunc("GET "+prefix+"/authorize", s.authorize)
	mux.HandleFunc("POST "+prefix+"/authorize", s.consent)
	mux.HandleFunc("POST "+prefix+"/token", s.token)
	mux.HandleFunc("POST "+prefix+"/revoke", s.revoke)
}
func headers(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("X-Frame-Options", "DENY")
}
func jsonResponse(w http.ResponseWriter, status int, value any) {
	headers(w)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func fail(w http.ResponseWriter, status int, code string) {
	jsonResponse(w, status, map[string]string{"error": code})
}
func (s *Server) admit(w http.ResponseWriter, r *http.Request) bool {
	headers(w)
	if r.Host != strings.TrimPrefix(s.cfg.Origin, "https://") {
		fail(w, 400, "invalid_request")
		return false
	}
	if !s.limit.Allow() {
		w.Header().Set("Retry-After", "1")
		fail(w, 429, "temporarily_unavailable")
		return false
	}
	return true
}
func (s *Server) metadata(w http.ResponseWriter, r *http.Request) {
	if !s.admit(w, r) {
		return
	}
	jsonResponse(w, 200, map[string]any{"issuer": s.cfg.Origin, "authorization_endpoint": s.cfg.Origin + prefix + "/authorize", "token_endpoint": s.cfg.Origin + prefix + "/token", "registration_endpoint": s.cfg.Origin + prefix + "/register", "revocation_endpoint": s.cfg.Origin + prefix + "/revoke", "response_types_supported": []string{"code"}, "grant_types_supported": []string{"authorization_code", "refresh_token"}, "token_endpoint_auth_methods_supported": []string{"none"}, "code_challenge_methods_supported": []string{"S256"}, "scopes_supported": []string{VerifyScope, TransactionScope, "offline_access"}})
}
func (s *Server) resourceMetadata(w http.ResponseWriter, r *http.Request) {
	if !s.admit(w, r) {
		return
	}
	jsonResponse(w, 200, map[string]any{"resource": s.cfg.Resource, "authorization_servers": []string{s.cfg.Origin}, "scopes_supported": []string{VerifyScope, TransactionScope}, "bearer_methods_supported": []string{"header"}})
}
func randomRef() (string, error) {
	b := make([]byte, 32)
	if _, e := io.ReadFull(rand.Reader, b); e != nil {
		return "", cs.ErrUnavailable
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func hash(v string) string {
	x := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(x[:])
}
func only(values url.Values, allowed ...string) bool {
	for key, v := range values {
		if !slices.Contains(allowed, key) || len(v) != 1 {
			return false
		}
	}
	return true
}
func (s *Server) redirect(raw string) bool {
	u, e := url.Parse(raw)
	if e != nil || len(raw) > 2048 || u.Host == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" || u.RawQuery != "" {
		return false
	}
	if u.Scheme == "https" {
		return u.Hostname() != ""
	}
	return s.cfg.AllowLoopbackRedirects && u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost" || u.Hostname() == "::1") && u.Port() != ""
}

type registration struct {
	RedirectURIs  []string `json:"redirect_uris"`
	Name          string   `json:"client_name"`
	GrantTypes    []string `json:"grant_types"`
	ResponseTypes []string `json:"response_types"`
	AuthMethod    string   `json:"token_endpoint_auth_method"`
	Scope         string   `json:"scope"`
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	if !s.admit(w, r) {
		return
	}
	if !s.registrationLimit.Allow() {
		w.Header().Set("Retry-After", "60")
		fail(w, 429, "temporarily_unavailable")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		fail(w, 400, "invalid_client_metadata")
		return
	}
	raw, e := io.ReadAll(r.Body)
	var in registration
	if e != nil || decode(raw, &in) != nil || len(in.RedirectURIs) < 1 || len(in.RedirectURIs) > 4 || len(in.Name) > 80 || (in.AuthMethod != "" && in.AuthMethod != "none") {
		fail(w, 400, "invalid_client_metadata")
		return
	}
	for _, u := range in.RedirectURIs {
		if !s.redirect(u) {
			fail(w, 400, "invalid_redirect_uri")
			return
		}
	}
	for _, g := range in.GrantTypes {
		if g != "authorization_code" && g != "refresh_token" {
			fail(w, 400, "invalid_client_metadata")
			return
		}
	}
	for _, v := range in.ResponseTypes {
		if v != "code" {
			fail(w, 400, "invalid_client_metadata")
			return
		}
	}
	scopes := []string{VerifyScope, TransactionScope, "offline_access"}
	for _, v := range strings.Fields(in.Scope) {
		if !slices.Contains(scopes, v) {
			fail(w, 400, "invalid_scope")
			return
		}
	}
	id, e := randomRef()
	if e != nil {
		fail(w, 503, "temporarily_unavailable")
		return
	}
	client := fosite.DefaultClient{ID: id, Public: true, RedirectURIs: in.RedirectURIs, GrantTypes: []string{"authorization_code", "refresh_token"}, ResponseTypes: []string{"code"}, Scopes: scopes, Audience: []string{s.cfg.Resource}}
	b, _ := json.Marshal(client)
	if e = s.cfg.State.Put(r.Context(), cs.Record{Kind: "client", Key: id, Subject: id, RequestID: id, Expires: time.Now().Add(time.Hour), Active: true, Value: b}); e != nil {
		fail(w, 503, "temporarily_unavailable")
		return
	}
	jsonResponse(w, 201, map[string]any{"client_id": id, "client_id_issued_at": time.Now().Unix(), "redirect_uris": client.RedirectURIs, "grant_types": client.GrantTypes, "response_types": client.ResponseTypes, "token_endpoint_auth_method": "none", "scope": strings.Join(scopes, " ")})
}
func (s *Server) parseAuthorize(r *http.Request) (fosite.AuthorizeRequester, error) {
	if len(r.URL.RawQuery) > 8192 {
		return nil, fosite.ErrInvalidRequest
	}
	q, e := url.ParseQuery(r.URL.RawQuery)
	if e != nil {
		return nil, fosite.ErrInvalidRequest
	}
	if !only(q, "client_id", "redirect_uri", "response_type", "state", "scope", "resource", "code_challenge", "code_challenge_method", "ui_locales") {
		return nil, fosite.ErrInvalidRequest
	}
	for _, v := range q {
		if len(v) != 1 {
			return nil, fosite.ErrInvalidRequest
		}
	}
	// OpenAI sends this optional display-language preference. The current UI
	// falls back to English; the hint supplies no account, scope, redirect or
	// consent authority. Keep it scalar and bounded, and never render it.
	if locales := q.Get("ui_locales"); len(locales) > 256 || strings.IndexFunc(locales, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return nil, fosite.ErrInvalidRequest
	}
	challenge, err := base64.RawURLEncoding.DecodeString(q.Get("code_challenge"))
	if err != nil || len(challenge) != 32 || base64.RawURLEncoding.EncodeToString(challenge) != q.Get("code_challenge") || q.Get("resource") != s.cfg.Resource || q.Get("code_challenge_method") != "S256" || q.Get("response_type") != "code" {
		return nil, fosite.ErrInvalidRequest
	}
	ar, e := s.provider.NewAuthorizeRequest(r.Context(), r)
	if e != nil {
		return nil, e
	}
	if !ar.GetRequestedScopes().Has(VerifyScope) {
		return nil, fosite.ErrInvalidScope
	}
	ar.SetRequestedAudience(fosite.Arguments{s.cfg.Resource})
	return ar, nil
}

var consentPage = template.Must(template.New("connect").Parse(`<!doctype html><html lang="en"><meta charset="utf-8"><title>Connect Cvera</title><h1>Connect your Cvera verification account</h1><p>The requesting application's callback is {{.Callback}}.</p><p>Allow it to create verification requests and verify presentations separately shared by consenting holders. This does not authorize credential disclosure or issuance.</p><form method="post" action="/mcp03/oauth/authorize"><input type="hidden" name="pending" value="{{.Pending}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><button name="decision" value="allow">Connect</button><button name="decision" value="decline">Cancel</button></form></html>`))

func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	if !s.admit(w, r) {
		return
	}
	ar, e := s.parseAuthorize(r)
	if e != nil {
		fail(w, 400, "invalid_request")
		return
	}
	account, e := s.cfg.BrowserAccount(r)
	if e != nil || uuid.Validate(account) != nil || !s.cfg.AccountActive(r.Context(), account) {
		headers(w)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = template.Must(template.New("login").Parse(`<!doctype html><title>Sign in to Cvera</title><h1>Sign in to connect Cvera</h1><p>Sign in, then reconnect from your AI client.</p><a href="{{.}}">Sign in</a>`)).Execute(w, s.cfg.LoginURL)
		return
	}
	id, e := randomRef()
	if e != nil {
		fail(w, 503, "temporarily_unavailable")
		return
	}
	csrf, e := randomRef()
	if e != nil {
		fail(w, 503, "temporarily_unavailable")
		return
	}
	b, _ := json.Marshal(pending{r.URL.RawQuery, account, hash(csrf)})
	if e = s.cfg.State.Put(r.Context(), cs.Record{Kind: "oauth_pending", Key: id, Subject: account, RequestID: id, Expires: time.Now().Add(2 * time.Minute), Active: true, Value: b}); e != nil {
		fail(w, 503, "temporarily_unavailable")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: id + "." + csrf, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 120})
	headers(w)
	// Native form POSTs under no-referrer send Origin: null. Preserve the
	// HTTPS origin for the strict consent Origin check, without disclosing
	// the authorization path or query in Referer. Other responses retain
	// no-referrer; null and foreign consent origins remain forbidden.
	w.Header().Set("Referrer-Policy", "strict-origin")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = consentPage.Execute(w, map[string]string{"Callback": ar.GetRedirectURI().Host, "Pending": id, "CSRF": csrf})
}
func (s *Server) consent(w http.ResponseWriter, r *http.Request) {
	if !s.admit(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	if r.Header.Get("Origin") != s.cfg.Origin || r.URL.RawQuery != "" || r.ParseForm() != nil || !only(r.PostForm, "pending", "csrf", "decision") {
		fail(w, 403, "access_denied")
		return
	}
	for _, v := range r.PostForm {
		if len(v) != 1 {
			fail(w, 403, "access_denied")
			return
		}
	}
	id, csrf := r.PostForm.Get("pending"), r.PostForm.Get("csrf")
	cookie, e := r.Cookie(cookieName)
	if e != nil || len(id) != 43 || len(csrf) != 43 || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(id+"."+csrf)) != 1 {
		fail(w, 403, "access_denied")
		return
	}
	account, e := s.cfg.BrowserAccount(r)
	if e != nil || !s.cfg.AccountActive(r.Context(), account) {
		fail(w, 401, "access_denied")
		return
	}
	tx, e := s.cfg.State.Begin(r.Context())
	if e != nil {
		fail(w, 503, "temporarily_unavailable")
		return
	}
	defer s.cfg.State.Rollback(tx)
	rec, e := s.cfg.State.Get(tx, "oauth_pending", id)
	var p pending
	if e != nil || !rec.Active || decode(rec.Value, &p) != nil || p.Account != account || p.CSRF != hash(csrf) {
		fail(w, 403, "access_denied")
		return
	}
	u, _ := url.Parse(s.cfg.Origin + prefix + "/authorize?" + p.Query)
	request := r.Clone(r.Context())
	request.Method = "GET"
	request.URL = u
	request.Form = nil
	request.PostForm = nil
	request.Body = http.NoBody
	request.ContentLength = 0
	ar, e := s.parseAuthorize(request)
	if e != nil {
		fail(w, 400, "invalid_request")
		return
	}
	if e = s.cfg.State.Invalidate(tx, "oauth_pending", id); e != nil {
		fail(w, 403, "access_denied")
		return
	}
	if r.PostForm.Get("decision") != "allow" {
		if e = s.cfg.State.Commit(tx); e != nil {
			fail(w, 503, "temporarily_unavailable")
			return
		}
		s.provider.WriteAuthorizeError(r.Context(), w, ar, fosite.ErrAccessDenied)
		return
	}
	mac := hmac.New(sha256.New, s.cfg.Secret)
	_, _ = mac.Write([]byte("cvera.mcp03.integration.v1\x00" + account + "\x00" + ar.GetClient().GetID()))
	tenant := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	integration := Integration{tenant, account, ar.GetClient().GetID()}
	b, _ := json.Marshal(integration)
	clientRecord, e := s.consentClientRecord(tx, ar.GetClient())
	if e != nil || !clientRecord.Active {
		fail(w, 400, "invalid_client")
		return
	}
	if e = s.cfg.State.Put(tx, clientRecord); e != nil {
		fail(w, 503, "temporarily_unavailable")
		return
	}
	connection := cs.Record{Kind: "integration", Key: tenant, Subject: account, RequestID: ar.GetClient().GetID(), Expires: time.Now().Add(30 * 24 * time.Hour), Active: true, Value: b}
	if old, err := s.cfg.State.Get(tx, "integration", tenant); err == nil {
		connection.Revision = old.Revision
	} else if !errors.Is(err, cs.ErrNotFound) {
		fail(w, 503, "temporarily_unavailable")
		return
	}
	if e = s.cfg.State.Put(tx, connection); e != nil {
		fail(w, 503, "temporarily_unavailable")
		return
	}
	if e = s.cfg.State.Commit(tx); e != nil {
		fail(w, 503, "temporarily_unavailable")
		return
	}
	for _, scope := range ar.GetRequestedScopes() {
		ar.GrantScope(scope)
	}
	ar.GrantAudience(s.cfg.Resource)
	session := &fosite.DefaultSession{Subject: tenant, Extra: map[string]any{"resource": s.cfg.Resource}}
	response, e := s.provider.NewAuthorizeResponse(r.Context(), ar, session)
	if e != nil {
		s.provider.WriteAuthorizeError(r.Context(), w, ar, e)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
	s.provider.WriteAuthorizeResponse(r.Context(), w, ar, response)
}
func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	if !s.admit(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if r.ParseForm() != nil {
		fail(w, 400, "invalid_request")
		return
	}
	for _, v := range r.PostForm {
		if len(v) != 1 {
			fail(w, 400, "invalid_request")
			return
		}
	}
	if len(r.URL.RawQuery) != 0 || r.PostForm.Get("resource") != s.cfg.Resource {
		fail(w, 400, "invalid_target")
		return
	}
	if r.Header.Get("Authorization") != "" {
		fail(w, 400, "invalid_client")
		return
	}
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		if !only(r.PostForm, "grant_type", "client_id", "code", "code_verifier", "redirect_uri", "resource") {
			fail(w, 400, "invalid_request")
			return
		}
	case "refresh_token":
		if !only(r.PostForm, "grant_type", "client_id", "refresh_token", "resource", "scope") {
			fail(w, 400, "invalid_request")
			return
		}
	default:
		fail(w, 400, "unsupported_grant_type")
		return
	}
	ar, e := s.provider.NewAccessRequest(r.Context(), r, &fosite.DefaultSession{})
	if e != nil {
		s.provider.WriteAccessError(r.Context(), w, ar, e)
		return
	}
	if ar.GetSession().(*fosite.DefaultSession).Extra["resource"] != s.cfg.Resource {
		s.provider.WriteAccessError(r.Context(), w, ar, fosite.ErrInvalidGrant)
		return
	}
	if _, e = s.integration(r.Context(), ar.GetSession().GetSubject(), ar.GetClient().GetID()); e != nil {
		s.provider.WriteAccessError(r.Context(), w, ar, fosite.ErrAccessDenied)
		return
	}
	response, e := s.provider.NewAccessResponse(r.Context(), ar)
	if e != nil {
		s.provider.WriteAccessError(r.Context(), w, ar, e)
		return
	}
	s.provider.WriteAccessResponse(r.Context(), w, ar, response)
}
func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
	if !s.admit(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if r.ParseForm() != nil || len(r.URL.RawQuery) != 0 {
		fail(w, 400, "invalid_request")
		return
	}
	if r.Header.Get("Authorization") != "" || !only(r.PostForm, "token", "token_type_hint", "client_id") {
		fail(w, 400, "invalid_request")
		return
	}
	for _, v := range r.PostForm {
		if len(v) != 1 {
			fail(w, 400, "invalid_request")
			return
		}
	}
	e := s.provider.NewRevocationRequest(r.Context(), r)
	s.provider.WriteRevocationResponse(r.Context(), w, e)
}
func (s *Server) TokenVerifier(ctx context.Context, token string, r *http.Request) (*ma.TokenInfo, error) {
	info, e := s.verifyToken(ctx, token, r)
	if e != nil {
		return nil, e
	}
	info.Extra["revalidate"] = func(inner context.Context) bool {
		fresh, e := s.verifyToken(inner, token, r)
		return e == nil && fresh.UserID == info.UserID
	}
	return info, nil
}
func (s *Server) verifyToken(ctx context.Context, token string, r *http.Request) (*ma.TokenInfo, error) {
	if len(token) > 4096 || r.URL.Query().Has("access_token") {
		return nil, ma.ErrInvalidToken
	}
	use, req, e := s.provider.IntrospectToken(ctx, token, fosite.AccessToken, &fosite.DefaultSession{}, VerifyScope)
	if e != nil || use != fosite.AccessToken || req == nil || !slices.Equal([]string(req.GetGrantedAudience()), []string{s.cfg.Resource}) {
		return nil, ma.ErrInvalidToken
	}
	// Enforce current registration/retirement as well as the finite stored grant.
	if _, err := s.store.GetClient(ctx, req.GetClient().GetID()); err != nil {
		return nil, ma.ErrInvalidToken
	}
	session, ok := req.GetSession().(*fosite.DefaultSession)
	if !ok || session.Extra["resource"] != s.cfg.Resource {
		return nil, ma.ErrInvalidToken
	}
	integration, e := s.integration(ctx, session.Subject, req.GetClient().GetID())
	if e != nil {
		return nil, ma.ErrInvalidToken
	}
	return &ma.TokenInfo{UserID: integration.Tenant, Scopes: []string(req.GetGrantedScopes()), Expiration: session.GetExpiresAt(fosite.AccessToken), Extra: map[string]any{"clientID": integration.Client}}, nil
}
func (s *Server) integration(ctx context.Context, tenant, client string) (Integration, error) {
	r, e := s.cfg.State.Get(ctx, "integration", tenant)
	var v Integration
	if e != nil || !r.Active || decode(r.Value, &v) != nil || v.Tenant != tenant || v.Client != client || r.Subject != v.Account || !s.cfg.AccountActive(ctx, v.Account) {
		return Integration{}, ma.ErrInvalidToken
	}
	return v, nil
}

// Connection resolves the existing consented account/client binding for the
// shared workflow. Caller-supplied account names or issuer roles are not used.
func (s *Server) Connection(ctx context.Context, tenant string) (Integration, string, error) {
	r, e := s.cfg.State.Get(ctx, "integration", tenant)
	var v Integration
	if e != nil || !r.Active || decode(r.Value, &v) != nil || v.Tenant != tenant || r.Subject != v.Account || !s.cfg.AccountActive(ctx, v.Account) {
		return Integration{}, "", ma.ErrInvalidToken
	}
	client, e := s.store.GetClient(ctx, v.Client)
	if e != nil || len(client.GetRedirectURIs()) == 0 {
		return Integration{}, "", ma.ErrInvalidToken
	}
	u, e := url.Parse(client.GetRedirectURIs()[0])
	if e != nil || u.Host == "" {
		return Integration{}, "", ma.ErrInvalidToken
	}
	return v, u.Host, nil
}

type Connection struct {
	Ref      string `json:"connectionRef"`
	Callback string `json:"callbackHost"`
	Active   bool   `json:"active"`
	Expires  int64  `json:"expires"`
}

func (s *Server) Connections(ctx context.Context, account string) ([]Connection, error) {
	if !s.cfg.AccountActive(ctx, account) {
		return nil, ma.ErrInvalidToken
	}
	records, e := s.cfg.State.Connections(ctx, account)
	if e != nil {
		return nil, cs.ErrUnavailable
	}
	out := make([]Connection, 0, len(records))
	for _, r := range records {
		var v Integration
		if decode(r.Value, &v) != nil || v.Account != account || r.Subject != account || v.Tenant != r.Key {
			return nil, cs.ErrUnavailable
		}
		callback := "Unavailable client"
		if client, e := s.store.GetClient(ctx, v.Client); e == nil && len(client.GetRedirectURIs()) > 0 {
			if u, e := url.Parse(client.GetRedirectURIs()[0]); e == nil {
				callback = u.Host
			}
		}
		out = append(out, Connection{v.Tenant, callback, r.Active, r.Expires.Unix()})
	}
	return out, nil
}
func (s *Server) Disconnect(ctx context.Context, account, tenant string) error {
	tx, e := s.cfg.State.Begin(ctx)
	if e != nil {
		return cs.ErrUnavailable
	}
	defer s.cfg.State.Rollback(tx)
	r, e := s.cfg.State.Get(tx, "integration", tenant)
	var v Integration
	if e != nil || decode(r.Value, &v) != nil || v.Account != account || v.Tenant != tenant || r.Subject != account || !s.cfg.AccountActive(tx, account) {
		return ErrConnectionUnavailable
	}
	if e = s.cfg.State.Disconnect(tx, tenant, account); e != nil {
		return cs.ErrUnavailable
	}
	if e = s.cfg.State.Commit(tx); e != nil {
		return cs.ErrUnavailable
	}
	return nil
}
