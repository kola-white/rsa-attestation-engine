package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/jsonschema-go/jsonschema"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/auth"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evt"
)

func assertCredentialOpenAPI(t *testing.T, code int, body []byte) {
	t.Helper()
	raw, e := os.ReadFile("../../../../docs/api/credential-access.openapi.json")
	if e != nil {
		t.Fatal(e)
	}
	var doc struct {
		Paths map[string]struct {
			Get struct {
				Responses map[string]struct {
					Content map[string]struct {
						Schema *jsonschema.Schema `json:"schema"`
					} `json:"content"`
				} `json:"responses"`
			} `json:"get"`
		} `json:"paths"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		t.Fatal("invalid OpenAPI")
	}
	s := doc.Paths["/v1/requests/{request_id}/credential"].Get.Responses[fmt.Sprint(code)].Content["application/json"].Schema
	if s == nil {
		t.Fatal("missing OpenAPI response schema")
	}
	r, e := s.Resolve(nil)
	if e != nil {
		t.Fatal(e)
	}
	var data any
	if json.Unmarshal(body, &data) != nil {
		t.Fatal("invalid response JSON")
	}
	if e = r.Validate(data); e != nil {
		t.Fatal("HTTP response violates OpenAPI", e)
	}
}

func TestCredentialOpenAPIErrors(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		name, role, id string
		status         int
	}{{"missing-token", "", "11111111-1111-4111-8111-111111111111", 401}, {"role-denied", "hr", "11111111-1111-4111-8111-111111111111", 403}, {"invalid-request", "requestor", "invalid", 404}, {"unavailable", "requestor", "11111111-1111-4111-8111-111111111111", 503}} {
		t.Run(tc.name, func(t *testing.T) {
			r := gin.New()
			r.Use(auth.GinRequireAuth("local-synthetic-contract-test-secret", "test", "test"))
			h := &evt.CandidateHandlers{}
			r.GET("/v1/requests/:request_id/credential", h.Credential)
			req := httptest.NewRequest("GET", "/v1/requests/"+tc.id+"/credential", nil)
			if tc.role != "" {
				role := auth.RoleRequestor
				if tc.role == "hr" {
					role = auth.RoleHRReviewer
				}
				token, e := auth.MintAccessTokenHS256("local-synthetic-contract-test-secret", "test", "test", "11111111-1111-4111-8111-111111111111", "", []auth.Role{role}, time.Minute)
				if e != nil {
					t.Fatal(e)
				}
				req.Header.Set("Authorization", "Bearer "+token)
			}
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != tc.status {
				t.Fatal("wrong status", w.Code)
			}
			assertCredentialOpenAPI(t, w.Code, w.Body.Bytes())
		})
	}
}
