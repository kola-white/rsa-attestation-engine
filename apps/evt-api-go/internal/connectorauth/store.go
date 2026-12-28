// Package connectorauth delegates OAuth protocol/PKCE to Ory Fosite. Its state
// adapter shares the bounded encrypted store; it grants no employer authority.
package connectorauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"

	cs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorstate"
	"github.com/ory/fosite"
)

type OAuthStore struct {
	State      cs.Store
	registered map[string]RegisteredClient
	resource   string
}

func stateError(err error) error {
	if errors.Is(err, cs.ErrNotFound) {
		return fosite.ErrNotFound
	}
	return fosite.ErrServerError
}
func decode(raw []byte, value any) error {
	if len(raw) > 2<<20 {
		return cs.ErrUnavailable
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(value) != nil {
		return cs.ErrUnavailable
	}
	if d.Decode(new(any)) != io.EOF {
		return cs.ErrUnavailable
	}
	return nil
}
func (s *OAuthStore) GetClient(ctx context.Context, id string) (fosite.Client, error) {
	r, e := s.State.Get(ctx, "client", id)
	if c, known := s.registered[id]; known {
		if !c.Enabled || (e == nil && !r.Active) {
			return nil, fosite.ErrNotFound
		}
		if e != nil && !errors.Is(e, cs.ErrNotFound) {
			return nil, stateError(e)
		}
		if e == nil {
			var lease fosite.DefaultClient
			if decode(r.Value, &lease) != nil || lease.ID != id || !lease.Public || len(lease.Secret) != 0 {
				return nil, fosite.ErrNotFound
			}
		}
		return registeredDefault(c, s.resource), nil
	}
	if e != nil {
		return nil, stateError(e)
	}
	var client fosite.DefaultClient
	if !r.Active || decode(r.Value, &client) != nil || client.ID != id || !client.Public || len(client.Secret) != 0 {
		return nil, fosite.ErrNotFound
	}
	return &client, nil
}

// Assertion/client-credentials grants are intentionally not installed.
func (s *OAuthStore) ClientAssertionJWTValid(context.Context, string) error {
	return fosite.ErrRequestNotSupported
}
func (s *OAuthStore) SetClientAssertionJWT(context.Context, string, time.Time) error {
	return fosite.ErrRequestNotSupported
}

func (s *OAuthStore) put(ctx context.Context, kind, key string, request fosite.Requester, expires time.Time) error {
	if expires.IsZero() {
		return fosite.ErrServerError
	}
	b, e := json.Marshal(request)
	if e != nil {
		return fosite.ErrServerError
	}
	e = s.State.Put(ctx, cs.Record{Kind: kind, Key: key, Subject: request.GetSession().GetSubject(), RequestID: request.GetID(), Expires: expires, Value: b, Active: true})
	if e != nil {
		return stateError(e)
	}
	return nil
}
func (s *OAuthStore) get(ctx context.Context, kind, key string) (fosite.Requester, bool, error) {
	r, e := s.State.Get(ctx, kind, key)
	if e != nil {
		return nil, false, stateError(e)
	}
	req := fosite.NewRequest()
	req.Session = &fosite.DefaultSession{}
	if decode(r.Value, req) != nil || req.GetSession().GetSubject() != r.Subject || req.GetID() != r.RequestID {
		return nil, false, fosite.ErrServerError
	}
	return req, r.Active, nil
}
func (s *OAuthStore) CreateAuthorizeCodeSession(ctx context.Context, key string, r fosite.Requester) error {
	return s.put(ctx, "oauth_code", key, r, r.GetSession().GetExpiresAt(fosite.AuthorizeCode))
}
func (s *OAuthStore) GetAuthorizeCodeSession(ctx context.Context, key string, _ fosite.Session) (fosite.Requester, error) {
	r, active, e := s.get(ctx, "oauth_code", key)
	if e != nil {
		return nil, e
	}
	if !active {
		return r, fosite.ErrInvalidatedAuthorizeCode
	}
	return r, nil
}
func (s *OAuthStore) InvalidateAuthorizeCodeSession(ctx context.Context, key string) error {
	e := s.State.Invalidate(ctx, "oauth_code", key)
	if errors.Is(e, cs.ErrConflict) {
		return fosite.ErrInvalidatedAuthorizeCode
	}
	if e != nil {
		return stateError(e)
	}
	return nil
}
func (s *OAuthStore) CreateAccessTokenSession(ctx context.Context, key string, r fosite.Requester) error {
	if e := s.put(ctx, "oauth_access", key, r, r.GetSession().GetExpiresAt(fosite.AccessToken)); e != nil {
		return e
	}
	// Active OAuth connection leases roll with legitimate token renewal, not
	// with anonymous registration. No credential/issuer lifetime is extended.
	integration, e := s.State.Get(ctx, "integration", r.GetSession().GetSubject())
	var value Integration
	if e != nil || !integration.Active || decode(integration.Value, &value) != nil || value.Tenant != r.GetSession().GetSubject() || value.Client != r.GetClient().GetID() {
		return fosite.ErrServerError
	}
	client, e := s.State.Get(ctx, "client", value.Client)
	if errors.Is(e, cs.ErrNotFound) {
		registered, known := s.registered[value.Client]
		if !known || !registered.Enabled {
			return fosite.ErrServerError
		}
		b, err := json.Marshal(registeredDefault(registered, s.resource))
		if err != nil {
			return fosite.ErrServerError
		}
		// A validated refresh grant may renew its finite SQL lease; public
		// registration alone never creates a token or an account connection.
		client = cs.Record{Kind: "client", Key: value.Client, Subject: value.Client, RequestID: value.Client, Active: true, Value: b}
	} else if e != nil || !client.Active {
		return fosite.ErrServerError
	}
	for _, rec := range []cs.Record{integration, client} {
		if rec.Expires.Before(time.Now().Add(15 * 24 * time.Hour)) {
			rec.Expires = time.Now().Add(30 * 24 * time.Hour)
			if e = s.State.Put(ctx, rec); e != nil {
				return fosite.ErrServerError
			}
		}
	}
	return nil
}
func (s *OAuthStore) GetAccessTokenSession(ctx context.Context, key string, _ fosite.Session) (fosite.Requester, error) {
	r, active, e := s.get(ctx, "oauth_access", key)
	if e != nil {
		return nil, e
	}
	if !active {
		return nil, fosite.ErrNotFound
	}
	return r, nil
}
func (s *OAuthStore) DeleteAccessTokenSession(ctx context.Context, key string) error {
	e := s.State.Invalidate(ctx, "oauth_access", key)
	if errors.Is(e, cs.ErrConflict) {
		return nil
	}
	return e
}
func (s *OAuthStore) CreateRefreshTokenSession(ctx context.Context, key, _ string, r fosite.Requester) error {
	return s.put(ctx, "oauth_refresh", key, r, r.GetSession().GetExpiresAt(fosite.RefreshToken))
}
func (s *OAuthStore) GetRefreshTokenSession(ctx context.Context, key string, _ fosite.Session) (fosite.Requester, error) {
	r, active, e := s.get(ctx, "oauth_refresh", key)
	if e != nil {
		return nil, e
	}
	if !active {
		return r, fosite.ErrInactiveToken
	}
	return r, nil
}
func (s *OAuthStore) DeleteRefreshTokenSession(ctx context.Context, key string) error {
	e := s.State.Invalidate(ctx, "oauth_refresh", key)
	if errors.Is(e, cs.ErrConflict) {
		return nil
	}
	return e
}
func (s *OAuthStore) RotateRefreshToken(ctx context.Context, _ string, key string) error {
	// Conditional invalidation is serialized with replacement token creation in
	// Fosite's transaction. Concurrent refresh reuse cannot produce two grants.
	e := s.State.Invalidate(ctx, "oauth_refresh", key)
	if e != nil {
		return fosite.ErrInactiveToken
	}
	return nil
}
func (s *OAuthStore) RevokeRefreshToken(ctx context.Context, id string) error {
	return s.State.RevokeRequest(ctx, id)
}
func (s *OAuthStore) RevokeAccessToken(ctx context.Context, id string) error {
	return s.State.RevokeRequest(ctx, id)
}
func (s *OAuthStore) CreatePKCERequestSession(ctx context.Context, key string, r fosite.Requester) error {
	return s.put(ctx, "oauth_pkce", key, r, r.GetSession().GetExpiresAt(fosite.AuthorizeCode))
}
func (s *OAuthStore) GetPKCERequestSession(ctx context.Context, key string, _ fosite.Session) (fosite.Requester, error) {
	r, active, e := s.get(ctx, "oauth_pkce", key)
	if e != nil {
		return nil, e
	}
	if !active {
		return nil, fosite.ErrNotFound
	}
	return r, nil
}
func (s *OAuthStore) DeletePKCERequestSession(ctx context.Context, key string) error {
	return s.State.Delete(ctx, "oauth_pkce", key)
}
func (s *OAuthStore) BeginTX(ctx context.Context) (context.Context, error) { return s.State.Begin(ctx) }
func (s *OAuthStore) Commit(ctx context.Context) error                     { return s.State.Commit(ctx) }
func (s *OAuthStore) Rollback(ctx context.Context) error                   { return s.State.Rollback(ctx) }
