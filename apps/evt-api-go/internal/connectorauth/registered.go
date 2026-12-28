package connectorauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"

	cs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorstate"
	"github.com/ory/fosite"
)

// RegisteredClient is owner-governed, non-secret application metadata. It is
// not a session, consent, access/refresh token, issuer or holder authority.
// Disabled entries must be retained to deny any remaining SQL lease as well.
type RegisteredClient struct {
	ID           string   `json:"id"`
	RedirectURIs []string `json:"redirectURIs"`
	Enabled      bool     `json:"enabled"`
}

// ValidateRegisteredClients also serves the existing protected owner-config
// consumer. Anonymous DCR cannot populate this list or change its policy.
func ValidateRegisteredClients(clients []RegisteredClient) error {
	if len(clients) > 4 {
		return cs.ErrUnavailable
	}
	seen := map[string]bool{}
	for _, c := range clients {
		raw, err := base64.RawURLEncoding.DecodeString(c.ID)
		if err != nil || len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != c.ID || seen[c.ID] || len(c.RedirectURIs) < 1 || len(c.RedirectURIs) > 2 {
			return cs.ErrUnavailable
		}
		seen[c.ID] = true
		redirects := map[string]bool{}
		for _, value := range c.RedirectURIs {
			u, err := url.Parse(value)
			if err != nil || len(value) > 2048 || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.Fragment != "" || strings.Contains(u.Host, "*") || redirects[value] {
				return cs.ErrUnavailable
			}
			redirects[value] = true
		}
	}
	return nil
}

func registeredDefault(c RegisteredClient, resource string) *fosite.DefaultClient {
	return &fosite.DefaultClient{ID: c.ID, Public: true, RedirectURIs: append([]string(nil), c.RedirectURIs...), GrantTypes: []string{"authorization_code", "refresh_token"}, ResponseTypes: []string{"code"}, Scopes: []string{VerifyScope, TransactionScope, "offline_access"}, Audience: []string{resource}}
}

// consentClientRecord creates only the existing finite SQL connection lease,
// after authentication and explicit allow. Missing anonymous registrations are
// never restored. No previous pending/code/token/consent record is reactivated.
func (s *Server) consentClientRecord(ctx context.Context, client fosite.Client) (cs.Record, error) {
	r, err := s.cfg.State.Get(ctx, "client", client.GetID())
	if err != nil {
		c, known := s.store.registered[client.GetID()]
		if !errors.Is(err, cs.ErrNotFound) || !known || !c.Enabled {
			return cs.Record{}, cs.ErrNotFound
		}
		r = cs.Record{Kind: "client", Key: client.GetID(), Subject: client.GetID(), RequestID: client.GetID(), Active: true}
	}
	if !r.Active {
		return cs.Record{}, cs.ErrNotFound
	}
	if _, known := s.store.registered[client.GetID()]; known {
		b, e := json.Marshal(client)
		if e != nil {
			return cs.Record{}, cs.ErrUnavailable
		}
		r.Value = b
	}
	r.Expires = time.Now().Add(30 * 24 * time.Hour)
	return r, nil
}
