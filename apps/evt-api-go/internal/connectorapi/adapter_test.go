package connectorapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	ca "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorauth"
	pa "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/presentationaccess"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// This double tests only transport/principal propagation. Actual cryptographic
// verification, persistence and replay checks are exercised by presentationaccess
// against isolated PostgreSQL; this is not an alternative verification engine.
type recordingWorkflow struct {
	mu      sync.Mutex
	tenants []string
}

func (w *recordingWorkflow) record(tenant string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.tenants = append(w.tenants, tenant)
}
func (w *recordingWorkflow) Create(_ context.Context, tenant, id, purpose string) (pa.Created, error) {
	w.record(tenant)
	return pa.Created{Contract: pa.Contract, TransactionRef: "test-request", Status: "WAITING_FOR_HOLDER"}, nil
}
func (w *recordingWorkflow) Status(_ context.Context, tenant, ref string) (pa.Created, error) {
	w.record(tenant)
	return pa.Created{Contract: pa.Contract, TransactionRef: ref, Status: "SUBMITTED", PresentationRef: "test-presentation"}, nil
}
func (w *recordingWorkflow) Verify(_ context.Context, tenant, ref, presentation string) (pa.Outcome, error) {
	w.record(tenant)
	return pa.Outcome{Contract: pa.Contract, Synthetic: true, PointInTime: true, Execution: "PERFORMED"}, nil
}

type transport struct {
	base  http.RoundTripper
	token string
}

func (t transport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header = r.Header.Clone()
	r.Header.Set("Authorization", "Bearer "+t.token)
	return t.base.RoundTrip(r)
}
func setup(t *testing.T) (*httptest.Server, *Adapter, *recordingWorkflow) {
	t.Helper()
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(ts.Close)
	w := new(recordingWorkflow)
	a, e := New(Config{Origin: ts.URL, Version: "synthetic-transport-test", Workflow: w, TokenVerifier: func(_ context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
		if token != "synthetic-full" && token != "synthetic-read" {
			return nil, auth.ErrInvalidToken
		}
		scopes := []string{ca.VerifyScope}
		if token == "synthetic-full" {
			scopes = append(scopes, ca.TransactionScope)
		}
		return &auth.TokenInfo{UserID: "trusted-synthetic-tenant", Scopes: scopes, Expiration: time.Now().Add(time.Minute)}, nil
	}})
	if e != nil {
		t.Fatal(e)
	}
	mux := http.NewServeMux()
	a.Register(mux)
	ts.Config.Handler = mux
	return ts, a, w
}
func connect(t *testing.T, ts *httptest.Server, token string) *mcp.ClientSession {
	t.Helper()
	client := ts.Client()
	client.Transport = transport{client.Transport, token}
	c := mcp.NewClient(&mcp.Implementation{Name: "independent-synthetic-client", Version: "1"}, nil)
	s, e := c.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: ts.URL + "/mcp", HTTPClient: client}, nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	return s
}
func TestSDKAndAPICallTheSameWorkflowWithTrustedPrincipal(t *testing.T) {
	ts, _, w := setup(t)
	session := connect(t, ts, "synthetic-full")
	ctx := context.Background()
	list, e := session.ListTools(ctx, nil)
	if e != nil || len(list.Tools) != 3 {
		t.Fatal("tools", list, e)
	}
	for _, tool := range list.Tools {
		if strings.Contains(tool.Name, "issue") || strings.Contains(tool.Name, "consent") {
			t.Fatal("holder/issuer tool exposed")
		}
	}
	for _, p := range []*mcp.CallToolParams{
		{Name: "create_verification_request", Arguments: map[string]any{"idempotencyKey": "synthetic_idempotency", "purpose": pa.Purpose}},
		{Name: "get_verification_request", Arguments: map[string]any{"transactionRef": "test-request"}},
		{Name: "verify_presentation", Arguments: map[string]any{"transactionRef": "test-request", "presentationRef": "test-presentation"}},
	} {
		r, e := session.CallTool(ctx, p)
		if e != nil || r.IsError || r.StructuredContent == nil {
			t.Fatal("tool", p.Name, r, e)
		}
	}
	// Raw credentials, injected principal and trust policy are not tool inputs.
	for _, extra := range []string{"presentation", "tenant", "trust"} {
		r, e := session.CallTool(ctx, &mcp.CallToolParams{Name: "verify_presentation", Arguments: map[string]any{"transactionRef": "test-request", "presentationRef": "test-presentation", extra: "forbidden"}})
		if e == nil && !r.IsError {
			t.Fatal("extra tool input accepted", extra)
		}
	}
	r, _ := http.NewRequest("POST", ts.URL+"/mcp03/api/verify", strings.NewReader(`{"transactionRef":"test-request","presentationRef":"test-presentation"}`))
	r.Header.Set("Authorization", "Bearer synthetic-full")
	r.Header.Set("Content-Type", "application/json")
	resp, e := ts.Client().Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer resp.Body.Close()
	var out pa.Outcome
	if json.NewDecoder(resp.Body).Decode(&out) != nil || resp.StatusCode != 200 || out.Contract != pa.Contract {
		t.Fatal("API", resp.StatusCode, out)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.tenants) != 4 {
		t.Fatalf("workflow called %d times", len(w.tenants))
	}
	for _, tenant := range w.tenants {
		if tenant != "trusted-synthetic-tenant" {
			t.Fatal("caller supplied principal", tenant)
		}
	}
}
func TestReadScopeCannotProvisionRequests(t *testing.T) {
	ts, _, w := setup(t)
	session := connect(t, ts, "synthetic-read")
	r, e := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "create_verification_request", Arguments: map[string]any{"idempotencyKey": "synthetic_idempotency", "purpose": pa.Purpose}})
	if e == nil && !r.IsError {
		t.Fatal("read token provisioned request")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.tenants) != 0 {
		t.Fatal("unauthorized workflow call")
	}
}
func TestHTTPBoundaryMetadataOriginsAndLimits(t *testing.T) {
	ts, _, w := setup(t)
	for _, test := range []struct {
		token, origin, query, host string
		status                     int
	}{
		{status: 401},
		{token: "unknown", status: 401},
		{token: "synthetic-full", origin: "https://evil.invalid", status: 403},
		{token: "synthetic-full", query: "?access_token=secret", status: 400},
		{token: "synthetic-full", host: "evil.invalid", status: 400},
	} {
		r, _ := http.NewRequest("POST", ts.URL+"/mcp"+test.query, strings.NewReader(`{}`))
		if test.token != "" {
			r.Header.Set("Authorization", "Bearer "+test.token)
		}
		if test.origin != "" {
			r.Header.Set("Origin", test.origin)
		}
		if test.host != "" {
			r.Host = test.host
		}
		resp, e := ts.Client().Do(r)
		if e != nil {
			t.Fatal(e)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != test.status {
			t.Fatalf("boundary got %d want %d", resp.StatusCode, test.status)
		}
		if test.token == "" && !strings.Contains(resp.Header.Get("WWW-Authenticate"), "/.well-known/oauth-protected-resource/mcp") {
			t.Fatal("discovery challenge missing")
		}
	}
	r, _ := http.NewRequest("OPTIONS", ts.URL+"/mcp", nil)
	r.Header.Set("Origin", ts.URL)
	resp, e := ts.Client().Do(r)
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.StatusCode != 204 || resp.Header.Get("Access-Control-Allow-Origin") != ts.URL {
		t.Fatal("preflight", resp.StatusCode)
	}
	r, _ = http.NewRequest("POST", ts.URL+"/mcp", strings.NewReader(strings.Repeat("x", 9000)))
	r.Header.Set("Authorization", "Bearer synthetic-full")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	resp, e = ts.Client().Do(r)
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.StatusCode != 413 {
		t.Fatal("unbounded input", resp.StatusCode)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.tenants) != 0 {
		t.Fatal("boundary reached workflow")
	}
}
func TestFreeUsageBudgetIsBounded(t *testing.T) {
	ts, _, _ := setup(t)
	for i := 0; i < 11; i++ {
		r, _ := http.NewRequest("POST", ts.URL+"/mcp03/api/status", strings.NewReader(`{"transactionRef":"test-request"}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer synthetic-read")
		resp, e := ts.Client().Do(r)
		if e != nil {
			t.Fatal(e)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		want := 200
		if i == 10 {
			want = 429
		}
		if resp.StatusCode != want {
			t.Fatalf("call %d got %d want %d", i, resp.StatusCode, want)
		}
	}
}

func TestListedToolsExplicitlyDeclareRequiredMarketplaceHints(t *testing.T) {
	ts, _, _ := setup(t)
	session := connect(t, ts, "synthetic-full")
	list, err := session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range list.Tools {
		raw, err := json.Marshal(tool)
		if err != nil {
			t.Fatal(err)
		}
		var wire struct {
			Annotations map[string]json.RawMessage `json:"annotations"`
		}
		if err := json.Unmarshal(raw, &wire); err != nil {
			t.Fatal(err)
		}
		for _, hint := range []string{"readOnlyHint", "openWorldHint", "destructiveHint"} {
			value, exists := wire.Annotations[hint]
			if !exists {
				t.Errorf("%s omits required marketplace annotation %s", tool.Name, hint)
				continue
			}
			var actual bool
			if err := json.Unmarshal(value, &actual); err != nil {
				t.Errorf("%s %s is not boolean", tool.Name, hint)
				continue
			}
			expected := hint == "readOnlyHint" && tool.Name == "get_verification_request"
			if actual != expected {
				t.Errorf("%s %s = %v, want %v", tool.Name, hint, actual, expected)
			}
		}
	}
}
