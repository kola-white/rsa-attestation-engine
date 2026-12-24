package connectorcontrol

import (
	app "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorapp"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
	"testing"
	"time"
)

func TestAnchorTransitionCannotChangeNamespaceOrPolicy(t *testing.T) {
	before := app.FileConfig{Epoch: "preserved_epoch_1234567890", Generation: "preserved_generation", StateKey: "preserved_data", OAuthSecret: "preserved_oauth", ReferenceKey: "preserved_references", Origin: "https://api.example.invalid", Trust: pt.Input{Anchor: pt.Anchor{KID: "old", Key: pt.JWK{N: "old-key"}}, Policy: pt.Policy{MinTrustVersion: 3, MinStatusVersion: 4}}}
	after := before
	after.Trust.Anchor = pt.Anchor{KID: "next", Key: pt.JWK{N: "next-key"}}
	after.RequestKID = "mcp03-request-next"
	after.RequestFrom = time.Now()
	after.RequestUntil = after.RequestFrom.Add(30 * 24 * time.Hour)
	if !transitionConfig(before, after) {
		t.Fatal("exact bounded pin/broker transition rejected")
	}
	mutations := []func(*app.FileConfig){func(c *app.FileConfig) { c.Epoch = "reset-epoch" }, func(c *app.FileConfig) { c.Generation = "new-generation" }, func(c *app.FileConfig) { c.StateKey = "other-data" }, func(c *app.FileConfig) { c.OAuthSecret = "other-oauth" }, func(c *app.FileConfig) { c.ReferenceKey = "other-references" }, func(c *app.FileConfig) { c.Origin = "https://other.invalid" }, func(c *app.FileConfig) { c.Trust.Policy.MinStatusVersion = 1 }}
	for _, mutate := range mutations {
		wrong := after
		mutate(&wrong)
		if transitionConfig(before, wrong) {
			t.Fatal("unrelated transition accepted", wrong)
		}
	}
	same := after
	same.Trust.Anchor = before.Trust.Anchor
	if transitionConfig(before, same) {
		t.Fatal("same root accepted as successor")
	}
}
