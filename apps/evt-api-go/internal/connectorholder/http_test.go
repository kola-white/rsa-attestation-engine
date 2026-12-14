package connectorholder

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	pa "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/presentationaccess"
)

type fakeWorkflow struct {
	calls          atomic.Int32
	account, token string
}

func (f *fakeWorkflow) HolderContext(_ context.Context, a, r string) (pa.Context, error) {
	f.calls.Add(1)
	f.account = a
	return pa.Context{TransactionRef: r}, nil
}
func (f *fakeWorkflow) Select(_ context.Context, a, r, d string) (pa.Handoff, error) {
	f.calls.Add(1)
	f.account = a
	return pa.Handoff{Contract: pa.Contract}, nil
}
func (f *fakeWorkflow) Submit(_ context.Context, t string, _ pa.Upload) (pa.Submitted, error) {
	f.calls.Add(1)
	f.token = t
	return pa.Submitted{Status: "SUBMITTED"}, nil
}
func (f *fakeWorkflow) Decline(_ context.Context, a, r string) (pa.Created, error) {
	f.calls.Add(1)
	f.account = a
	return pa.Created{Status: "DECLINED"}, nil
}
func (f *fakeWorkflow) PrivateReceipt(_ context.Context, a, r string) (pa.Receipt, error) {
	f.calls.Add(1)
	f.account = a
	return pa.Receipt{Contract: pa.Contract}, nil
}
func (f *fakeWorkflow) DeletePrivateReceipt(_ context.Context, a, r string) error {
	f.calls.Add(1)
	f.account = a
	return nil
}
func setup(t *testing.T) (*Handler, *fakeWorkflow, *http.ServeMux) {
	t.Helper()
	f := new(fakeWorkflow)
	h, e := New(Config{Origin: "https://cvera.invalid", LoginURL: "https://cvera.invalid/login", Workflow: f, Account: func(r *http.Request) (string, error) {
		if r.Header.Get("Authorization") == "Bearer synthetic-application-access" {
			return "existing-synthetic-account", nil
		}
		if r.Header.Get("Cookie") == "ory_kratos_session=synthetic-session" {
			return "existing-synthetic-account", nil
		}
		return "", errors.New("invalid existing account")
	}})
	if e != nil {
		t.Fatal(e)
	}
	mux := http.NewServeMux()
	h.Register(mux)
	return h, f, mux
}
func call(mux *http.ServeMux, path, body, authorization, cookie, origin string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "https://cvera.invalid"+path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if authorization != "" {
		r.Header.Set("Authorization", authorization)
	}
	if cookie != "" {
		r.Header.Set("Cookie", cookie)
	}
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}
func TestVerifierTokensCannotBecomeHolderOrRecipientAuthority(t *testing.T) {
	_, f, mux := setup(t)
	for _, path := range []string{"/mcp03/holder/context", "/mcp03/holder/profile", "/mcp03/holder/select", "/mcp03/holder/decline", "/mcp03/receipt/read", "/mcp03/receipt/delete"} {
		w := call(mux, path, `{}`, "Bearer synthetic-oauth-verifier", "", "")
		if w.Code != 401 {
			t.Fatal("verifier became private account", path, w.Code)
		}
	}
	if f.calls.Load() != 0 {
		t.Fatal("unauthorized workflow call")
	}
}

func TestHolderProfileUsesAuthenticatedAccountAndRejectsCallerPolicy(t *testing.T) {
	h, _, mux := setup(t)
	var account string
	h.cfg.Profile = func(_ context.Context, a string) (any, error) {
		account = a
		return map[string]string{"expectedSubject": a}, nil
	}
	w := call(mux, "/mcp03/holder/profile", `{"account":"forged","anchor":{}}`, "Bearer synthetic-application-access", "", "")
	if w.Code != 400 || account != "" {
		t.Fatal("profile accepted caller identity/policy", w.Code)
	}
	w = call(mux, "/mcp03/holder/profile", `{}`, "Bearer synthetic-application-access", "", "")
	if w.Code != 200 || account != "existing-synthetic-account" || !strings.Contains(w.Body.String(), account) {
		t.Fatal("authenticated profile", w.Code)
	}
	w = call(mux, "/mcp03/holder/profile", `{}`, "", "ory_kratos_session=synthetic-session", "https://evil.invalid")
	if w.Code != 403 {
		t.Fatal("profile cookie CSRF", w.Code)
	}
}
func TestPrivateCookieActionsRequireExactOriginAndStrictBody(t *testing.T) {
	_, f, mux := setup(t)
	for _, origin := range []string{"", "https://evil.invalid"} {
		w := call(mux, "/mcp03/holder/context", `{"transactionRef":"reference"}`, "", "ory_kratos_session=synthetic-session", origin)
		if w.Code != 403 {
			t.Fatal("cookie CSRF boundary", w.Code)
		}
	}
	w := call(mux, "/mcp03/holder/context", `{"transactionRef":"reference","account":"forged"}`, "", "ory_kratos_session=synthetic-session", "https://cvera.invalid")
	if w.Code != 400 || f.calls.Load() != 0 {
		t.Fatal("caller supplied private account")
	}
	w = call(mux, "/mcp03/holder/context", `{"transactionRef":"reference"}`, "", "ory_kratos_session=synthetic-session", "https://cvera.invalid")
	if w.Code != 200 || f.account != "existing-synthetic-account" {
		t.Fatal("existing private account", w.Code)
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("private response security headers")
	}
}
func TestSubmitUsesOnlyItsPrivateTransferCapability(t *testing.T) {
	_, f, mux := setup(t)
	token := strings.Repeat("t", 43)
	w := call(mux, "/mcp03/holder/submit", `{}`, "Bearer "+token, "ory_kratos_session=synthetic-session", "")
	if w.Code != 403 {
		t.Fatal("cookie confused with transfer")
	}
	w = call(mux, "/mcp03/holder/submit", `{}`, "Bearer synthetic-application-access", "", "")
	if w.Code != 401 {
		t.Fatal("application token confused with transfer")
	}
	w = call(mux, "/mcp03/holder/submit", `{"presentation":"synthetic-proof","preview":"synthetic-private-preview","receipt":{}}`, "Bearer "+token, "", "")
	if w.Code != 200 || f.token != token || f.calls.Load() != 1 {
		t.Fatal("scoped private submission", w.Code)
	}
}
func TestPagesContainNoPrivateDataAndDoNotAllowInlineScripts(t *testing.T) {
	_, _, mux := setup(t)
	for _, path := range []string{"/mcp03/holder", "/mcp03/receipt", "/mcp03/assets/app.js", "/mcp03/assets/app.css"} {
		r := httptest.NewRequest("GET", "https://cvera.invalid"+path, nil)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatal("page", path, w.Code)
		}
		b, _ := io.ReadAll(w.Result().Body)
		if len(b) == 0 || strings.Contains(string(b), "synthetic-application-access") {
			t.Fatal("static page data")
		}
		if strings.Contains(w.Header().Get("Content-Security-Policy"), "unsafe-inline") {
			t.Fatal("inline script permitted")
		}
	}
	w := call(mux, "/mcp03/holder/context?transactionRef=secret", `{}`, "Bearer synthetic-application-access", "", "")
	if w.Code != 400 {
		t.Fatal("private reference in query accepted")
	}
}
