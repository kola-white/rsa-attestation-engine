// Package connectormaterial refreshes a fixed operator-installed public profile.
// It fetches no caller URLs and verifies no credentials or personal information.
package connectormaterial

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	cs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorstate"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
	pa "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/presentationaccess"
)

var ErrRefresh = errors.New("PUBLIC_MATERIAL_NOT_CURRENT")
var compact = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

type Config struct {
	Trust     pt.Input
	StatusURL string
	State     cs.Store
	Ready     func(context.Context) bool
	Client    *http.Client
}
type Health struct {
	State                string `json:"state"`
	LastAuthenticatedUTC string `json:"lastAuthenticatedUTC,omitempty"`
	TrustVersion         int64  `json:"trustVersion,omitempty"`
	StatusVersion        int64  `json:"statusVersion,omitempty"`
	TrustIat             int64  `json:"trustIat,omitempty"`
	StatusIat            int64  `json:"statusIat,omitempty"`
}
type Cache struct {
	cfg           Config
	client        *http.Client
	mu            sync.RWMutex
	trust, status pt.Artifact
	health        Health
	validUntil    int64
	gate          chan struct{}
}

func New(c Config) (*Cache, error) {
	for _, value := range []string{c.Trust.Policy.TrustURI, c.StatusURL} {
		u, e := url.Parse(value)
		if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return nil, ErrRefresh
		}
	}
	if c.State == nil || c.Ready == nil || c.Trust.Policy.TrustURI == c.StatusURL || c.Trust.Credential != "" || c.Trust.Policy.ExpectedSubject != "" {
		return nil, ErrRefresh
	}
	for _, v := range []*int64{c.Trust.Policy.MaxTrustAge, c.Trust.Policy.MaxStatusAge} {
		if v != nil && (*v < 1 || *v > 900) {
			return nil, ErrRefresh
		}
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
	return &Cache{cfg: c, client: &client, trust: pt.Artifact{Availability: "UNAVAILABLE"}, status: pt.Artifact{Availability: "UNAVAILABLE"}, health: Health{State: "NOT_READY"}, gate: make(chan struct{}, 1)}, nil
}
func (c *Cache) fetch(ctx context.Context, uri string) (string, error) {
	r, e := http.NewRequestWithContext(ctx, "GET", uri, nil)
	if e != nil {
		return "", ErrRefresh
	}
	r.Header.Set("Accept", "application/jwt")
	r.Header.Set("Cache-Control", "no-cache")
	resp, e := c.client.Do(r)
	if e != nil {
		return "", ErrRefresh
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", ErrRefresh
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, pt.MaxBytes+1))
	if e != nil || len(b) > pt.MaxBytes {
		return "", ErrRefresh
	}
	raw := strings.TrimSpace(string(b))
	if !compact.MatchString(raw) {
		return "", ErrRefresh
	}
	return raw, nil
}
func (c *Cache) fail() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.trust = pt.Artifact{Availability: "UNAVAILABLE"}
	c.status = pt.Artifact{Availability: "UNAVAILABLE"}
	c.health.State = "NOT_CURRENT"
}

// Refresh never initializes missing state. Updated authenticated observations
// are committed even when the pair is rejected; no older material is retried to
// conceal rollback. No cache success is published before the durable commit.
func (c *Cache) Refresh(ctx context.Context) error {
	select {
	case c.gate <- struct{}{}:
		defer func() { <-c.gate }()
	default:
		return ErrRefresh
	}
	if !c.cfg.Ready(ctx) {
		c.fail()
		return ErrRefresh
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	trust, e := c.fetch(ctx, c.cfg.Trust.Policy.TrustURI)
	if e != nil {
		c.fail()
		return e
	}
	status, e := c.fetch(ctx, c.cfg.StatusURL)
	if e != nil {
		// Still authenticate/retain a newer fetched trust descriptor. A status
		// outage must not hide a known trust/key/authority change.
		status = ""
	}
	tx, e := c.cfg.State.Begin(ctx)
	if e != nil {
		c.fail()
		return ErrRefresh
	}
	defer c.cfg.State.Rollback(tx)
	if !c.cfg.Ready(tx) {
		c.fail()
		return ErrRefresh
	}
	r, e := c.cfg.State.Get(tx, "trust", pa.ProfileStateKey(c.cfg.Trust))
	if e != nil || !r.Active {
		c.fail()
		return ErrRefresh
	}
	state, e := pt.RestoreState(r.Value)
	if e != nil {
		c.fail()
		return ErrRefresh
	}
	policy := c.cfg.Trust.Policy
	policy.Now = time.Now().Unix()
	metadata, observed := pt.ObservePublication(trust, status, c.cfg.Trust.Anchor, policy, state)
	r.Value, e = state.Snapshot()
	if e != nil {
		c.fail()
		return ErrRefresh
	}
	r.Expires = time.Now().Add(30 * 24 * time.Hour)
	if c.cfg.State.Put(tx, r) != nil || c.cfg.State.Commit(tx) != nil {
		c.fail()
		return ErrRefresh
	}
	if observed != nil {
		c.fail()
		return ErrRefresh
	}
	// These exact immutable tokens have just passed the existing engine. Read
	// their authenticated deadlines so monitoring also respects short exp/TTL,
	// not merely the maximum configured age.
	var tr struct {
		Exp int64 `json:"exp"`
	}
	var st struct {
		Exp int64 `json:"exp"`
		TTL int64 `json:"ttl"`
	}
	tb, _ := base64.RawURLEncoding.DecodeString(strings.Split(trust, ".")[1])
	sb, _ := base64.RawURLEncoding.DecodeString(strings.Split(status, ".")[1])
	if json.Unmarshal(tb, &tr) != nil || json.Unmarshal(sb, &st) != nil {
		c.fail()
		return ErrRefresh
	}
	deadline := min(tr.Exp, st.Exp, metadata.StatusIat+st.TTL+1)
	if c.cfg.Trust.Anchor.ValidUntil != nil {
		deadline = min(deadline, *c.cfg.Trust.Anchor.ValidUntil)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.trust = pt.Artifact{Availability: "AVAILABLE", JWS: trust}
	c.status = pt.Artifact{Availability: "AVAILABLE", JWS: status}
	c.validUntil = deadline
	c.health = Health{State: "AUTHENTICATED_CURRENT", LastAuthenticatedUTC: time.Now().UTC().Format(time.RFC3339), TrustVersion: metadata.TrustVersion, StatusVersion: metadata.StatusVersion, TrustIat: metadata.TrustIat, StatusIat: metadata.StatusIat}
	return nil
}
func (c *Cache) Material(context.Context) (*pt.Artifact, *pt.Artifact) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	t, s := c.trust, c.status
	return &t, &s
}
func (c *Cache) Health() Health {
	c.mu.RLock()
	defer c.mu.RUnlock()
	h := c.health
	if h.State == "AUTHENTICATED_CURRENT" {
		now := time.Now().Unix()
		maxTrust, maxStatus := int64(900), int64(900)
		if c.cfg.Trust.Policy.MaxTrustAge != nil {
			maxTrust = *c.cfg.Trust.Policy.MaxTrustAge
		}
		if c.cfg.Trust.Policy.MaxStatusAge != nil {
			maxStatus = *c.cfg.Trust.Policy.MaxStatusAge
		}
		if now < h.TrustIat || now < h.StatusIat || now >= c.validUntil || now-h.TrustIat > maxTrust || now-h.StatusIat > maxStatus {
			h.State = "NOT_CURRENT"
		}
	}
	return h
}

// Run is a single sequential fixed-interval worker. It never publishes tokens,
// extends authority/key validity, provisions infrastructure or activates gates.
func (c *Cache) Run(ctx context.Context) {
	_ = c.Refresh(ctx)
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = c.Refresh(ctx)
		}
	}
}
