// Package connectorholder serves the authenticated private holder/receipt
// channel. It accepts no OAuth verifier authority for human holder actions.
package connectorholder

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	ca "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorauth"
	pa "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/presentationaccess"
	"golang.org/x/time/rate"
)

type Workflow interface {
	HolderContext(context.Context, string, string) (pa.Context, error)
	Select(context.Context, string, string, string) (pa.Handoff, error)
	Submit(context.Context, string, pa.Upload) (pa.Submitted, error)
	Decline(context.Context, string, string) (pa.Created, error)
	PrivateReceipt(context.Context, string, string) (pa.Receipt, error)
	DeletePrivateReceipt(context.Context, string, string) error
}
type ConnectionAccess interface {
	Connections(context.Context, string) ([]ca.Connection, error)
	Disconnect(context.Context, string, string) error
}
type Config struct {
	Origin, LoginURL string
	Account          func(*http.Request) (string, error)
	Workflow         Workflow
	Connections      ConnectionAccess
	Profile          func(context.Context, string) (any, error)
}
type Handler struct {
	cfg   Config
	host  string
	limit *rate.Limiter
	gate  chan struct{}
}
type request struct {
	TransactionRef   string `json:"transactionRef"`
	CredentialDigest string `json:"credentialDigest,omitempty"`
}
type receiptRequest struct {
	ReceiptRef string `json:"receiptRef"`
}

func New(c Config) (*Handler, error) {
	u, e := url.Parse(c.Origin)
	login, le := url.Parse(c.LoginURL)
	if e != nil || le != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || login.Scheme != "https" || login.Host == "" || login.User != nil || login.Fragment != "" || c.Account == nil || c.Workflow == nil {
		return nil, errors.New("private connector configuration unavailable")
	}
	return &Handler{c, u.Host, rate.NewLimiter(2, 8), make(chan struct{}, 2)}, nil
}
func (h *Handler) Register(mux *http.ServeMux) {
	mux.Handle("/mcp03/holder/context", h.wrap(http.HandlerFunc(h.context), 8192, true))
	mux.Handle("/mcp03/holder/profile", h.wrap(http.HandlerFunc(h.profile), 8192, true))
	mux.Handle("/mcp03/holder/select", h.wrap(http.HandlerFunc(h.selectCredential), 8192, true))
	mux.Handle("/mcp03/holder/decline", h.wrap(http.HandlerFunc(h.decline), 8192, true))
	mux.Handle("/mcp03/holder/submit", h.wrap(http.HandlerFunc(h.submit), 2<<20, false))
	mux.Handle("/mcp03/receipt/read", h.wrap(http.HandlerFunc(h.receipt), 8192, true))
	mux.Handle("/mcp03/receipt/delete", h.wrap(http.HandlerFunc(h.deleteReceipt), 8192, true))
	mux.Handle("/mcp03/connections/list", h.wrap(http.HandlerFunc(h.connections), 8192, true))
	mux.Handle("/mcp03/connections/disconnect", h.wrap(http.HandlerFunc(h.disconnect), 8192, true))
	h.registerPages(mux)
}
func headers(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
}

type accountKey struct{}

func (h *Handler) wrap(next http.Handler, size int64, account bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers(w)
		if r.Host != h.host || r.URL.RawQuery != "" || len(r.Header.Values("Authorization")) > 1 || len(r.Header.Values("Origin")) > 1 {
			http.Error(w, "REQUEST_NOT_ALLOWED", 400)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "METHOD_NOT_ALLOWED", 405)
			return
		}
		origin := r.Header.Get("Origin")
		if origin != "" && origin != h.cfg.Origin {
			http.Error(w, "ORIGIN_NOT_ALLOWED", 403)
			return
		}
		if account && r.Header.Get("Authorization") == "" && origin != h.cfg.Origin {
			http.Error(w, "SAME_ORIGIN_REQUIRED", 403)
			return
		}
		if r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "JSON_REQUIRED", 415)
			return
		}
		if !h.limit.Allow() {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "RATE_LIMITED", 429)
			return
		}
		select {
		case h.gate <- struct{}{}:
			defer func() { <-h.gate }()
		default:
			http.Error(w, "BUSY", 429)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, size)
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		r = r.WithContext(ctx)
		if account {
			a, e := h.cfg.Account(r)
			if e != nil || a == "" {
				http.Error(w, "ACTIVE_CVERA_ACCOUNT_REQUIRED", 401)
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), accountKey{}, a))
		}
		next.ServeHTTP(w, r)
	})
}
func read(w http.ResponseWriter, r *http.Request, v any) bool {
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
		code, message := 503, "SERVICE_UNAVAILABLE"
		for _, c := range []struct {
			err  error
			code int
		}{{pa.ErrUnavailable, 404}, {pa.ErrExpired, 410}, {pa.ErrConsent, 403}, {pa.ErrConflict, 409}, {pa.ErrBusy, 429}, {pa.ErrState, 503}, {pa.ErrFoundation, 503}, {ca.ErrConnectionUnavailable, 404}} {
			if errors.Is(e, c.err) {
				code = c.code
				message = c.err.Error()
				break
			}
		}
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
		return
	}
	_ = json.NewEncoder(w).Encode(v)
}
func who(r *http.Request) string { v, _ := r.Context().Value(accountKey{}).(string); return v }
func (h *Handler) profile(w http.ResponseWriter, r *http.Request) {
	var empty struct{}
	if !read(w, r, &empty) {
		return
	}
	if h.cfg.Profile == nil {
		write(w, nil, pa.ErrState)
		return
	}
	out, e := h.cfg.Profile(r.Context(), who(r))
	write(w, out, e)
}
func (h *Handler) context(w http.ResponseWriter, r *http.Request) {
	var in request
	if !read(w, r, &in) {
		return
	}
	if in.CredentialDigest != "" {
		http.Error(w, "INVALID_REQUEST", 400)
		return
	}
	out, e := h.cfg.Workflow.HolderContext(r.Context(), who(r), in.TransactionRef)
	write(w, out, e)
}
func (h *Handler) selectCredential(w http.ResponseWriter, r *http.Request) {
	var in request
	if !read(w, r, &in) {
		return
	}
	out, e := h.cfg.Workflow.Select(r.Context(), who(r), in.TransactionRef, in.CredentialDigest)
	write(w, out, e)
}
func (h *Handler) decline(w http.ResponseWriter, r *http.Request) {
	var in request
	if !read(w, r, &in) {
		return
	}
	if in.CredentialDigest != "" {
		http.Error(w, "INVALID_REQUEST", 400)
		return
	}
	out, e := h.cfg.Workflow.Decline(r.Context(), who(r), in.TransactionRef)
	write(w, out, e)
}
func (h *Handler) submit(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Cookie") != "" {
		http.Error(w, "TRANSFER_CAPABILITY_REQUIRED", 403)
		return
	}
	v := strings.Fields(r.Header.Get("Authorization"))
	if len(v) != 2 || !strings.EqualFold(v[0], "Bearer") || len(v[1]) != 43 {
		http.Error(w, "TRANSFER_CAPABILITY_REQUIRED", 401)
		return
	}
	var in pa.Upload
	if !read(w, r, &in) {
		return
	}
	out, e := h.cfg.Workflow.Submit(r.Context(), v[1], in)
	write(w, out, e)
}
func (h *Handler) receipt(w http.ResponseWriter, r *http.Request) {
	var in receiptRequest
	if !read(w, r, &in) {
		return
	}
	out, e := h.cfg.Workflow.PrivateReceipt(r.Context(), who(r), in.ReceiptRef)
	write(w, out, e)
}
func (h *Handler) deleteReceipt(w http.ResponseWriter, r *http.Request) {
	var in receiptRequest
	if !read(w, r, &in) {
		return
	}
	e := h.cfg.Workflow.DeletePrivateReceipt(r.Context(), who(r), in.ReceiptRef)
	write(w, map[string]bool{"deleted": e == nil}, e)
}
func (h *Handler) connections(w http.ResponseWriter, r *http.Request) {
	var in struct{}
	if !read(w, r, &in) {
		return
	}
	if h.cfg.Connections == nil {
		write(w, nil, pa.ErrState)
		return
	}
	out, e := h.cfg.Connections.Connections(r.Context(), who(r))
	write(w, out, e)
}
func (h *Handler) disconnect(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Ref string `json:"connectionRef"`
	}
	if !read(w, r, &in) {
		return
	}
	if h.cfg.Connections == nil {
		write(w, nil, pa.ErrState)
		return
	}
	e := h.cfg.Connections.Disconnect(r.Context(), who(r), in.Ref)
	write(w, map[string]bool{"disconnected": e == nil}, e)
}
