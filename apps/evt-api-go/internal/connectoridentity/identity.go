// Package connectoridentity binds connector access to existing active Cvera
// accounts and immutable issuance facts. It creates no accounts or authority.
package connectoridentity

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/auth"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/config"
	ec "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evidencecredential"
	pa "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/presentationaccess"
)

var ErrAccount = errors.New("ACTIVE_CVERA_ACCOUNT_REQUIRED")

type Config struct {
	DB interface {
		QueryRowContext(context.Context, string, ...any) *sql.Row
	} // Existing pool/transaction, no new connection pool.
	Auth         config.AuthConfig
	KratosOrigin string
	Facts        ec.Resolver
	Client       *http.Client // Optional trusted test transport; never request data.
}
type Bridge struct {
	cfg    Config
	client *http.Client
}

func New(c Config) (*Bridge, error) {
	u, e := url.Parse(c.KratosOrigin)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || c.DB == nil || c.Facts == nil || len(c.Auth.JWTSecret) < 32 || c.Auth.Issuer == "" || c.Auth.Audience == "" {
		return nil, ErrAccount
	}
	client := http.Client{Timeout: 3 * time.Second}
	if c.Client != nil {
		client = *c.Client
		client.Timeout = 3 * time.Second
	} else {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.Proxy = nil
		client.Transport = tr
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Bridge{c, &client}, nil
}
func canonical(s string) bool {
	v, e := uuid.Parse(s)
	return e == nil && v.String() == s && v != uuid.Nil
}
func (b *Bridge) Active(ctx context.Context, account string) bool {
	if !canonical(account) {
		return false
	}
	var active bool
	e := b.cfg.DB.QueryRowContext(ctx, `SELECT status='active' FROM public.domain_users WHERE id=$1::uuid`, account).Scan(&active)
	return e == nil && active
}

// Browser accepts only an actual Kratos browser session. An OAuth token,
// synthetic identity header or query argument cannot establish this identity.
func (b *Bridge) Browser(r *http.Request) (string, error) {
	if len(r.Header.Values("Authorization")) != 0 {
		return "", ErrAccount
	}
	c, e := r.Cookie("ory_kratos_session")
	if e != nil || len(c.Value) == 0 || len(c.Value) > 4096 {
		return "", ErrAccount
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	q, e := http.NewRequestWithContext(ctx, http.MethodGet, b.cfg.KratosOrigin+"/sessions/whoami", nil)
	if e != nil {
		return "", ErrAccount
	}
	q.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	q.Header.Set("Accept", "application/json")
	resp, e := b.client.Do(q)
	if e != nil {
		return "", ErrAccount
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", ErrAccount
	}
	var who struct {
		Active   bool `json:"active"`
		Identity struct {
			ID    string `json:"id"`
			State string `json:"state"`
		} `json:"identity"`
	}
	raw, e := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if e != nil || len(raw) > 65536 || json.Unmarshal(raw, &who) != nil || !who.Active || !canonical(who.Identity.ID) || (who.Identity.State != "" && who.Identity.State != "active") {
		return "", ErrAccount
	}
	var account string
	e = b.cfg.DB.QueryRowContext(ctx, `SELECT id::text FROM public.domain_users WHERE kratos_identity_id=$1 AND status='active'`, who.Identity.ID).Scan(&account)
	if e != nil || !canonical(account) {
		return "", ErrAccount
	}
	return account, nil
}

// Private accepts the existing application's access token, never a connector
// OAuth access token. Cookie access additionally requires a trusted Origin at
// the private HTTP boundary; Browser itself also serves OAuth's GET login flow.
func (b *Bridge) Private(r *http.Request) (string, error) {
	if len(r.Header.Values("Authorization")) == 0 {
		return b.Browser(r)
	}
	if len(r.Header.Values("Authorization")) != 1 {
		return "", ErrAccount
	}
	v := strings.Fields(r.Header.Get("Authorization"))
	if len(v) != 2 || !strings.EqualFold(v[0], "Bearer") || len(v[1]) > 4096 {
		return "", ErrAccount
	}
	claims, e := auth.VerifyAccessTokenHS256(v[1], b.cfg.Auth.JWTSecret, b.cfg.Auth.Issuer, b.cfg.Auth.Audience)
	if e != nil || !b.Active(r.Context(), claims.Sub) {
		return "", ErrAccount
	}
	return claims.Sub, nil
}

// Label is an existing account display label, not a verified employer identity.
// It appears only in the holder's signed private disclosure context.
func (b *Bridge) Label(ctx context.Context, account string) (string, error) {
	if !canonical(account) {
		return "", ErrAccount
	}
	var name sql.NullString
	if b.cfg.DB.QueryRowContext(ctx, `SELECT name FROM public.domain_users WHERE id=$1::uuid AND status='active'`, account).Scan(&name) != nil {
		return "", ErrAccount
	}
	if strings.TrimSpace(name.String) == "" {
		return "Cvera account " + account, nil
	}
	if len(name.String) > 256 {
		return "", ErrAccount
	}
	return name.String, nil
}

// Select resolves the exact existing token under existing fact locks. It never
// infers a human review from issuance time or accepts a subject from the proof.
func (b *Bridge) Select(ctx context.Context, holder, digest string) (pa.Selection, error) {
	if !b.Active(ctx, holder) || len(digest) != 64 {
		return pa.Selection{}, pa.ErrConsent
	}
	for _, c := range digest {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return pa.Selection{}, pa.ErrConsent
		}
	}
	var out pa.Selection
	e := b.cfg.Facts.WithFacts(ctx, digest, func(f ec.Facts) error {
		if f.TokenDigest != digest || f.Claims.Subject != holder || !f.BindingValid || !f.KnownStatus || f.ClaimRevoked || f.OriginalAdjudicatedAt.IsZero() || f.OriginalAdjudicatedAt.After(time.Now()) {
			return pa.ErrConsent
		}
		out = pa.Selection{Subject: holder, Digest: digest, Synthetic: false}
		return nil
	})
	if e != nil || out.Subject != holder || out.Digest != digest {
		return pa.Selection{}, pa.ErrConsent
	}
	return out, nil
}
