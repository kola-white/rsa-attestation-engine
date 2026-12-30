package reviewersample

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	api "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorapi"
	ca "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorauth"
	ch "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorholder"
	cp "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorprincipal"
	cs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorstate"
	ct "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectortest"
	pa "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/presentationaccess"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

type bearerTransport struct {
	base  http.RoundTripper
	token string
}

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header = r.Header.Clone()
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.base.RoundTrip(r)
}

// Real SQL, OAuth/PKCE, explicit consent, MCP, queue, native participant and
// verifier. Only the external account-login provider is a local fixture.
// This does not establish ChatGPT behavior or OpenAI marketplace acceptance.
func TestActualMCPReviewerWorkflowUsesNativeAutomatedHolder(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	db := ct.Postgres(t)
	base, e := cs.NewSQL(db.Runtime, bytes.Repeat([]byte{41}, 32), db.Epoch)
	if e != nil {
		t.Fatal(e)
	}
	mux := http.NewServeMux()
	ts := httptest.NewTLSServer(mux)
	defer ts.Close()
	const reviewer = "f0000000-0000-4000-8000-000000000031"
	const genuineAccount = "f0000000-0000-4000-8000-000000000032"
	account := func(r *http.Request) (string, error) {
		c, e := r.Cookie("fixture_session")
		if e != nil || (c.Value != reviewer && c.Value != genuineAccount) {
			return "", pa.ErrAccess
		}
		return c.Value, nil
	}
	active := func(_ context.Context, a string) bool { return a == reviewer || a == genuineAccount }
	oauth, e := ca.New(ca.Config{Origin: ts.URL, Resource: ts.URL + "/mcp", LoginURL: ts.URL + "/fixture/login", Secret: bytes.Repeat([]byte{42}, 32), State: base, BrowserAccount: account, AccountActive: active})
	if e != nil {
		t.Fatal(e)
	}
	oauth.Register(mux)
	lookup := func(ctx context.Context, tenant string) (pa.Recipient, error) {
		v, callback, e := oauth.Connection(ctx, tenant)
		if e != nil {
			return pa.Recipient{}, pa.ErrAccess
		}
		return pa.Recipient{Account: v.Account, Label: "Fixture recipient", AIClient: callback}, nil
	}
	fixture := testFixture(t)
	sample, e := New(Config{Enabled: true, Account: reviewer, Origin: ts.URL, Base: base, StateKey: bytes.Repeat([]byte{43}, 32), ReferenceKey: bytes.Repeat([]byte{44}, 32), Fixture: fixture, Lookup: lookup, AccountActive: active, Admission: func() bool { return true }})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = sample.Install(ctx, true); e != nil {
		t.Fatal(e)
	}
	other := testFixture(t)
	gt := other.Trust()
	gt.Anchor.Synthetic = false
	gt.Policy.AllowSynthetic = false
	genuine, e := pa.New(pa.Config{OperationGate: sample.service.OperationGate(), Origin: ts.URL, Portal: ts.URL, Mode: pa.Genuine, Generation: "genuine-test-generation", KID: "genuine-test-broker", ReferenceKey: bytes.Repeat([]byte{45}, 32), Signer: other.broker, SignerFrom: other.private.From, SignerUntil: other.private.Until, State: base, Trust: gt, Material: other.Material, GenuineReady: func(context.Context) bool { return true }, Authorize: cp.Check, Recipient: lookup, Credential: func(context.Context, string, string) (pa.Selection, error) { return pa.Selection{}, pa.ErrConsent }})
	if e != nil {
		t.Fatal(e)
	}
	gateway, e := NewGateway(genuine, sample, reviewer, lookup)
	if e != nil {
		t.Fatal(e)
	}
	go gateway.Run(ctx)
	for i := 0; i < 100 && !gateway.running.Load(); i++ {
		time.Sleep(time.Millisecond)
	}
	adapter, e := api.New(api.Config{Origin: ts.URL, Version: "isolated-automated-native-holder-test", Workflow: gateway, TokenVerifier: oauth.TokenVerifier})
	if e != nil {
		t.Fatal(e)
	}
	adapter.Register(mux)
	private, e := ch.New(ch.Config{Origin: ts.URL, LoginURL: ts.URL + "/fixture/login", Account: account, Workflow: gateway.Private(genuine), Connections: oauth})
	if e != nil {
		t.Fatal(e)
	}
	private.Register(mux)
	browser := ts.Client()
	browser.Jar, _ = cookiejar.New(nil)
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	do := func(req *http.Request) (int, []byte, http.Header) {
		t.Helper()
		resp, e := browser.Do(req)
		if e != nil {
			t.Fatal("fixture transport")
		}
		defer resp.Body.Close()
		raw, e := io.ReadAll(io.LimitReader(resp.Body, 65537))
		if e != nil || len(raw) > 65536 {
			t.Fatal("bounded body")
		}
		return resp.StatusCode, raw, resp.Header.Clone()
	}
	parseURL := func(raw string) *url.URL {
		t.Helper()
		u, e := url.Parse(raw)
		if e != nil {
			t.Fatal("URL fixture")
		}
		return u
	}
	connect := func(who string) (*mcp.ClientSession, string) {
		t.Helper()
		browser.Jar.SetCookies(parseURL(ts.URL), []*http.Cookie{{Name: "fixture_session", Value: who, Path: "/", Secure: true, HttpOnly: true}})
		callback := ts.URL + "/fixture/callback"
		body, _ := json.Marshal(map[string]any{"client_name": "Independent fixture recipient", "redirect_uris": []string{callback}, "token_endpoint_auth_method": "none"})
		req, _ := http.NewRequestWithContext(ctx, "POST", ts.URL+"/mcp03/oauth/register", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		status, raw, _ := do(req)
		var registration struct {
			ID string `json:"client_id"`
		}
		if status != 201 || json.Unmarshal(raw, &registration) != nil || registration.ID == "" {
			t.Fatal("DCR", status)
		}
		verifier := strings.Repeat("v", 43)
		sum := sha256.Sum256([]byte(verifier))
		nonce := strings.Repeat("s", 32)
		q := url.Values{"client_id": {registration.ID}, "redirect_uri": {callback}, "response_type": {"code"}, "state": {nonce}, "scope": {ca.VerifyScope + " " + ca.TransactionScope + " offline_access"}, "resource": {ts.URL + "/mcp"}, "code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}}
		req, _ = http.NewRequestWithContext(ctx, "GET", ts.URL+"/mcp03/oauth/authorize?"+q.Encode(), nil)
		status, raw, _ = do(req)
		if status != 200 {
			t.Fatal("consent page", status)
		}
		field := func(name string) string {
			m := regexp.MustCompile(`name="` + name + `" value="([A-Za-z0-9_-]+)"`).FindSubmatch(raw)
			if len(m) != 2 {
				t.Fatal("consent field")
			}
			return string(m[1])
		}
		form := url.Values{"pending": {field("pending")}, "csrf": {field("csrf")}, "decision": {"allow"}}
		req, _ = http.NewRequestWithContext(ctx, "POST", ts.URL+"/mcp03/oauth/authorize", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", ts.URL)
		status, _, headers := do(req)
		if status != 303 {
			t.Fatal("explicit consent", status)
		}
		loc := parseURL(headers.Get("Location"))
		if loc.Scheme+"://"+loc.Host+loc.Path != callback || loc.Query().Get("state") != nonce {
			t.Fatal("callback binding")
		}
		form = url.Values{"grant_type": {"authorization_code"}, "client_id": {registration.ID}, "code": {loc.Query().Get("code")}, "redirect_uri": {callback}, "code_verifier": {verifier}, "resource": {ts.URL + "/mcp"}}
		req, _ = http.NewRequestWithContext(ctx, "POST", ts.URL+"/mcp03/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		status, raw, _ = do(req)
		var tokens struct {
			Access string `json:"access_token"`
		}
		if status != 200 || json.Unmarshal(raw, &tokens) != nil || tokens.Access == "" {
			var problem struct {
				Error       string `json:"error"`
				Description string `json:"error_description"`
			}
			_ = json.Unmarshal(raw, &problem)
			t.Fatal("PKCE exchange", status, problem.Error, problem.Description)
		}
		request, _ := http.NewRequest("POST", ts.URL+"/mcp", nil)
		principal, e := oauth.TokenVerifier(ctx, tokens.Access, request)
		if e != nil {
			t.Fatal("native token")
		}
		client := *ts.Client()
		client.Transport = bearerTransport{client.Transport, tokens.Access}
		sdk := mcp.NewClient(&mcp.Implementation{Name: "independent-native-MCP-recipient", Version: "1"}, nil)
		session, e := sdk.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: ts.URL + "/mcp", HTTPClient: &client}, nil)
		if e != nil {
			t.Fatal("MCP initialize", e)
		}
		t.Cleanup(func() { session.Close() })
		return session, principal.UserID
	}
	session, tenant := connect(reviewer)
	tools, e := session.ListTools(ctx, nil)
	if e != nil || len(tools.Tools) != 3 {
		t.Fatal("tool discovery", e)
	}
	expected := map[string]bool{"create_verification_request": false, "get_verification_request": false, "verify_presentation": false}
	for _, tool := range tools.Tools {
		if _, ok := expected[tool.Name]; !ok {
			t.Fatal("N1 unexpected people-search/decision tool")
		}
		expected[tool.Name] = true
	}
	for _, seen := range expected {
		if !seen {
			t.Fatal("canonical tool missing")
		}
	}
	// Respect actual adapter rate limits. Do not widen budgets for tests.
	last := time.Now()
	call := func(s *mcp.ClientSession, name string, args any, out any, denied bool) {
		t.Helper()
		if wait := 600*time.Millisecond - time.Since(last); wait > 0 {
			time.Sleep(wait)
		}
		last = time.Now()
		result, e := s.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if denied {
			if e == nil && !result.IsError {
				t.Fatal("negative request accepted", name)
			}
			return
		}
		if e != nil || result.IsError {
			t.Fatal("MCP operation", name, e)
		}
		raw, e := json.Marshal(result.StructuredContent)
		if e != nil || json.Unmarshal(raw, out) != nil {
			t.Fatal("structured response")
		}
		if bytes.Contains(raw, []byte("Synthetic Sample Professional")) {
			t.Fatal("private claim leaked")
		}
	}
	var first pa.Created
	var outcome pa.Outcome
	for i, id := range []string{"reviewer_first_request_01", "reviewer_second_request_02"} {
		var created pa.Created
		call(session, "create_verification_request", api.CreateArgs{IdempotencyKey: id, Purpose: pa.Purpose}, &created, false)
		if !created.Synthetic || created.Participant != "AUTOMATED_SYNTHETIC_HOLDER" || created.HolderURL != "" {
			t.Fatal("sample labeling")
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			stage, e := sample.stage(ctx, tenant, created.TransactionRef)
			if e == nil && stage == "SUBMITTED" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("worker did not submit", e)
			}
			time.Sleep(10 * time.Millisecond)
		}
		var submitted pa.Created
		call(session, "get_verification_request", api.StatusArgs{TransactionRef: created.TransactionRef}, &submitted, false)
		if submitted.Status != "SUBMITTED" || submitted.PresentationRef == "" {
			t.Fatal("P3 state")
		}
		var got pa.Outcome
		call(session, "verify_presentation", api.VerifyArgs{TransactionRef: submitted.TransactionRef, PresentationRef: submitted.PresentationRef}, &got, false)
		if !got.Synthetic || got.Verification.Overall != "ACCEPTED_SYNTHETIC_PRESENTATION" || got.Verification.Consent != "NOT_OBSERVABLE" || got.Execution != "PERFORMED" {
			t.Fatal("P1/P2 acceptance")
		}
		if i == 0 {
			first = submitted
			outcome = got
		} else if submitted.TransactionRef == first.TransactionRef || submitted.PresentationRef == first.PresentationRef {
			t.Fatal("P2 distinct request")
		}
	}
	time.Sleep(7 * time.Second)
	var reconciled pa.Outcome
	call(session, "verify_presentation", api.VerifyArgs{TransactionRef: first.TransactionRef, PresentationRef: first.PresentationRef}, &reconciled, false)
	if reconciled.Execution != "RECONCILED" || reconciled.EvaluatedAt != outcome.EvaluatedAt || reconciled.ReceiptRef != outcome.ReceiptRef {
		t.Fatal("P4/N3 reconciliation")
	}
	call(session, "verify_presentation", map[string]any{"transactionRef": first.TransactionRef, "presentationRef": first.PresentationRef, "humanConsent": true}, nil, true)
	post := func(who, path, ref string) int {
		t.Helper()
		browser.Jar.SetCookies(parseURL(ts.URL), []*http.Cookie{{Name: "fixture_session", Value: who, Path: "/", Secure: true, HttpOnly: true}})
		body, _ := json.Marshal(map[string]string{"receiptRef": ref})
		req, _ := http.NewRequestWithContext(ctx, "POST", ts.URL+path, bytes.NewReader(body))
		req.Header.Set("Origin", ts.URL)
		req.Header.Set("Content-Type", "application/json")
		status, raw, _ := do(req)
		if status == 200 && path == "/mcp03/receipt/read" && (!bytes.Contains(raw, []byte("Synthetic Sample Professional")) || !bytes.Contains(raw, []byte(`"synthetic":true`))) {
			t.Fatal("P5 private context")
		}
		return status
	}
	if post(genuineAccount, "/mcp03/receipt/read", outcome.ReceiptRef) == 200 {
		t.Fatal("N2 foreign receipt")
	}
	if post(reviewer, "/mcp03/receipt/read", outcome.ReceiptRef) != 200 {
		t.Fatal("P5 receipt")
	}
	if post(reviewer, "/mcp03/receipt/delete", outcome.ReceiptRef) != 200 {
		t.Fatal("P5 deletion")
	}
	foreign, foreignTenant := connect(genuineAccount)
	call(foreign, "get_verification_request", api.StatusArgs{TransactionRef: first.TransactionRef}, nil, true)
	var waiting pa.Created
	call(foreign, "create_verification_request", api.CreateArgs{IdempotencyKey: "genuine_control_request_01", Purpose: pa.Purpose}, &waiting, false)
	if waiting.Synthetic || waiting.HolderURL == "" || waiting.Status != "WAITING_FOR_HOLDER" {
		t.Fatal("genuine holder was automated")
	}
	if _, e := sample.service.Status(cp.WithCheck(ctx, tenant, func(context.Context) bool { return true }), tenant, waiting.TransactionRef); e == nil {
		t.Fatal("sample consumed genuine transaction")
	}
	if foreignTenant == tenant {
		t.Fatal("tenant isolation")
	}
	if e = oauth.Disconnect(ctx, reviewer, tenant); e != nil {
		t.Fatal(e)
	}
	call(session, "get_verification_request", api.StatusArgs{TransactionRef: first.TransactionRef}, nil, true)
}
