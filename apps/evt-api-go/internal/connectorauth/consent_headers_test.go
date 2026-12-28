package connectorauth

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestConsentOriginPolicyIsScopedAndCSPUnchanged(t *testing.T) {
	f := setup(t)
	for _, authenticated := range []bool{false, true} {
		r, _ := http.NewRequest("GET", f.tls.URL+prefix+"/authorize?"+f.query().Encode(), nil)
		if authenticated {
			r.Header.Set("X-Synthetic-Test-Account", account)
		}
		resp, err := f.client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		expected := "no-referrer"
		if authenticated {
			expected = "strict-origin"
		}
		if resp.StatusCode != 200 || resp.Header.Get("Referrer-Policy") != expected {
			t.Fatal("page policy", authenticated, resp.StatusCode, resp.Header.Get("Referrer-Policy"))
		}
		if resp.Header.Get("Content-Security-Policy") != "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'" {
			t.Fatal("consent CSP changed")
		}
		if authenticated && (!strings.Contains(string(body), `name="csrf"`) || !strings.Contains(string(body), `value="allow"`) || !strings.Contains(string(body), `value="decline"`)) {
			t.Fatal("explicit consent form missing")
		}
	}
	resp, err := f.client.Get(f.tls.URL + prefix + "/authorize?client_id=invalid")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 || resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("error policy changed")
	}
}
