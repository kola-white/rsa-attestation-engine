package storage

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

func TestPublicationConditionalStorage(t *testing.T) {
	var mu sync.Mutex
	objects := map[string][]byte{}
	versions := map[string]string{}
	seq := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		key := r.URL.Path
		old, exists := objects[key]
		missing := func() {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(404)
			io.WriteString(w, `<Error><Code>NoSuchKey</Code></Error>`)
		}
		switch r.Method {
		case "GET":
			if !exists {
				missing()
				return
			}
			w.Header().Set("ETag", versions[key])
			w.Write(old)
		case "DELETE":
			delete(objects, key)
			delete(versions, key)
			w.WriteHeader(204)
		case "PUT":
			if r.Header.Get("If-None-Match") == "*" && exists || r.Header.Get("If-Match") != "" && r.Header.Get("If-Match") != versions[key] {
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(412)
				io.WriteString(w, `<Error><Code>PreconditionFailed</Code></Error>`)
				return
			}
			if r.Header.Get("If-Match") == "" && r.Header.Get("If-None-Match") == "" {
				t.Error("unconditional publication write")
			}
			if strings.Contains(key, "cvera-diagnostics/") && r.Header.Get("x-amz-acl") != "private" {
				t.Error("diagnostic made public")
			}
			if strings.Contains(key, "/synthetic/") {
				if r.Header.Get("x-amz-acl") != "public-read" {
					t.Error("public artifact ACL missing")
				}
				if strings.Contains(key, "/versions/") {
					if !strings.Contains(r.Header.Get("Cache-Control"), "immutable") {
						t.Error("immutable caching missing")
					}
				} else if !strings.Contains(r.Header.Get("Cache-Control"), "must-revalidate") {
					t.Error("mutable alias caching unsafe")
				}
			}
			b, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
			}
			seq++
			objects[key] = b
			versions[key] = fmt.Sprintf(`"%d"`, seq)
			w.Header().Set("ETag", versions[key])
		default:
			t.Error("unexpected method")
		}
	}))
	defer server.Close()
	client := s3.NewFromConfig(aws.Config{Region: "test", Credentials: credentials.NewStaticCredentialsProvider("fixture", "fixture", "")}, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(server.URL)
		o.UsePathStyle = true
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
	})
	store := newS3Store("synthetic-bucket", client)
	r := store.ProbePublicationConditions(context.Background())
	if !r.CreateDenied || !r.StaleUpdateDenied || !r.UpdateAccepted || !r.CleanupConfirmed || len(objects) != 0 {
		t.Fatalf("conditional capability/cleanup not established: %+v; remaining=%d", r, len(objects))
	}
	p := PublicationObjects{Store: store, Prefix: "synthetic"}
	if err := p.Put(context.Background(), "synthetic/versions/trust-1.jwt", []byte("immutable public artifact"), "application/jwt", ""); err != nil {
		t.Fatal(err)
	}
	if err := p.Put(context.Background(), "other/scope", []byte("x"), "application/jwt", ""); err == nil {
		t.Fatal("cross-namespace write allowed")
	}
	if err := p.Put(context.Background(), "synthetic/trust.jwt", []byte("public signed artifact"), "application/jwt", ""); err != nil {
		t.Fatal(err)
	}
	o, err := p.Get(context.Background(), "synthetic/trust.jwt")
	if err != nil || string(o.Body) != "public signed artifact" {
		t.Fatal(err)
	}
	if err = p.Put(context.Background(), "synthetic/trust.jwt", []byte("replacement"), "application/jwt", ""); err == nil {
		t.Fatal("create overwrote existing artifact")
	}
	if err = p.Put(context.Background(), "synthetic/trust.jwt", []byte("replacement"), "application/jwt", o.Revision); err != nil {
		t.Fatal(err)
	}
}
