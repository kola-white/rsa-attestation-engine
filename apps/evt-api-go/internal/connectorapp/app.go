package connectorapp

import (
	"context"
	"database/sql"
	"encoding/json"
	"golang.org/x/time/rate"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/config"
	api "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorapi"
	ca "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorauth"
	ch "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorholder"
	ci "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectoridentity"
	cm "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectormaterial"
	cp "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorprincipal"
	cs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorstate"
	cu "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorusage"
	ec "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evidencecredential"
	pa "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/presentationaccess"
	rs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/reviewersample"
)

type Dependencies struct {
	DB           *sql.DB
	Auth         config.AuthConfig
	KratosOrigin string
	Facts        ec.Resolver
	Version      string
}
type App struct {
	mux         *http.ServeMux
	origin      string
	state       *cs.SQLStore
	material    *cm.Cache
	from, until time.Time
	once        sync.Once
	maintenance sync.RWMutex
	lastPrune   time.Time
	file        FileConfig
	sample      *rs.Gateway
}

func Owns(path string) bool {
	return path == "/mcp" || strings.HasPrefix(path, "/mcp03/") || path == "/.well-known/oauth-authorization-server" || path == "/.well-known/oauth-protected-resource/mcp"
}
func New(path string, d Dependencies) (*App, error) {
	c, e := load(path)
	if e != nil {
		return nil, e
	}
	f := c.file
	state, e := cs.NewSQL(d.DB, c.stateKey, f.Epoch)
	if e != nil {
		return nil, ErrConfig
	}
	identity, e := ci.New(ci.Config{DB: state, Auth: d.Auth, KratosOrigin: d.KratosOrigin, Facts: d.Facts})
	if e != nil {
		return nil, ErrConfig
	}
	ready := func(ctx context.Context) bool { return EpochAllowed(f) && state.Ready(ctx, pa.Genuine) }
	auth, e := ca.New(ca.Config{Origin: f.Origin, Resource: f.Origin + "/mcp", LoginURL: f.LoginURL, Secret: c.oauthSecret, State: state, RegisteredClients: f.RegisteredClients, BrowserAccount: identity.Browser, AccountActive: identity.Active})
	if e != nil {
		return nil, ErrConfig
	}
	material, e := cm.New(cm.Config{Trust: f.Trust, StatusURL: f.StatusURL, State: state, Ready: ready})
	if e != nil {
		return nil, ErrConfig
	}
	usage, e := cu.New(state, c.referenceKey, f.Generation, pa.Genuine, f.UsageCohorts)
	if e != nil {
		return nil, ErrConfig
	}
	lookup := func(ctx context.Context, tenant string) (pa.Recipient, error) {
		connection, callback, e := auth.Connection(ctx, tenant)
		if e != nil {
			return pa.Recipient{}, pa.ErrUnavailable
		}
		label, e := identity.Label(ctx, connection.Account)
		if e != nil {
			return pa.Recipient{}, pa.ErrUnavailable
		}
		return pa.Recipient{Account: connection.Account, Label: label, AIClient: callback}, nil
	}
	flow, e := pa.New(pa.Config{Origin: f.Origin, Portal: f.Origin, Mode: pa.Genuine, Generation: f.Generation, KID: f.RequestKID, ReferenceKey: c.referenceKey, Signer: c.signer, SignerFrom: f.RequestFrom, SignerUntil: f.RequestUntil, State: state, Trust: f.Trust, Material: material.Material, GenuineReady: ready, Authorize: cp.Check, Observe: usage.Record, Credential: identity.Select, Recipient: lookup})
	if e != nil {
		return nil, ErrConfig
	}
	var workflow api.Workflow = flow
	var privateWorkflow ch.Workflow = flow
	var sampleGateway *rs.Gateway
	if spec := f.ReviewerSample; spec != nil {
		var runtime *rs.Runtime
		fixture, stateKey, referenceKey, sampleError := loadSample(c)
		if sampleError == nil {
			marker := ""
			runtime, sampleError = rs.New(rs.Config{Enabled: spec.Enabled, Account: spec.Account, Origin: f.Origin, Base: state, StateKey: stateKey, ReferenceKey: referenceKey, Fixture: fixture, OperationGate: flow.OperationGate(), Lookup: lookup, AccountActive: func(ctx context.Context, account string) bool { return ready(ctx) && identity.Active(ctx, account) }, Admission: sampleAdmission(spec.InstallationFile, func() string { return marker })})
			if sampleError == nil {
				marker, _ = runtime.Summary()["installation_sha256"].(string)
			}
		}
		// Missing/invalid sample material disables this account only. It never
		// redirects a sample operation to the genuine service.
		if sampleError != nil {
			runtime = nil
		}
		sampleGateway, e = rs.NewGateway(flow, runtime, spec.Account, lookup)
		if e != nil {
			return nil, ErrConfig
		}
		workflow, privateWorkflow = sampleGateway, sampleGateway.Private(flow)
	}
	transport, e := api.New(api.Config{Origin: f.Origin, AllowedOrigins: f.AllowedOrigins, Version: d.Version, Workflow: workflow, TokenVerifier: auth.TokenVerifier})
	if e != nil {
		return nil, ErrConfig
	}
	profileFor := func(ctx context.Context, account string) (any, error) {
		if !identity.Active(ctx, account) || (f.ReviewerSample != nil && f.ReviewerSample.Account == account) {
			return nil, pa.ErrAccess
		}
		return holderProfile(f, &c.signer.PublicKey, account)
	}
	private, e := ch.New(ch.Config{Origin: f.Origin, LoginURL: f.LoginURL, Account: identity.Private, Workflow: privateWorkflow, Connections: auth, Profile: profileFor})
	if e != nil {
		return nil, ErrConfig
	}
	a := &App{mux: http.NewServeMux(), origin: f.Origin, state: state, material: material, from: f.RequestFrom, until: f.RequestUntil, file: f, sample: sampleGateway}
	auth.Register(a.mux)
	transport.Register(a.mux)
	private.Register(a.mux)
	publicProfile, e := holderProfile(f, &c.signer.PublicKey, "")
	if e != nil {
		return nil, e
	}
	publicProfileBytes, e := json.Marshal(publicProfile)
	if e != nil {
		return nil, ErrConfig
	}
	profileLimit := rate.NewLimiter(2, 8)
	a.mux.HandleFunc("GET /mcp03/holder-profile", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.URL.RawQuery != "" {
			http.Error(w, "REQUEST_NOT_ALLOWED", 400)
			return
		}
		if !profileLimit.Allow() {
			http.Error(w, "FREE_CAPACITY_LIMIT", 429)
			return
		}
		w.Write(publicProfileBytes)
	})
	a.mux.HandleFunc("GET /mcp03/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		now := time.Now()
		if !now.Before(a.from) && now.Before(a.until) && ready(r.Context()) && material.Health().State == "AUTHENTICATED_CURRENT" && a.maintenanceOK() {
			if a.sample != nil {
				json.NewEncoder(w).Encode(map[string]any{"ready": true, "reviewerSample": a.sample.Health(r.Context())})
			} else {
				w.Write([]byte(`{"ready":true}`))
			}
			return
		}
		w.WriteHeader(503)
		if a.sample != nil {
			json.NewEncoder(w).Encode(map[string]any{"ready": false, "reviewerSample": a.sample.Health(r.Context())})
		} else {
			w.Write([]byte(`{"ready":false}`))
		}
	})
	return a, nil
}
func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	if !EpochAllowed(a.file) {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "MCP03_RECOVERY_FENCED", 503)
		return
	}
	if r.Host != strings.TrimPrefix(a.origin, "https://") {
		http.Error(w, "REQUEST_NOT_ALLOWED", 400)
		return
	}
	// These endpoints use public-client protocol credentials, never cookies.
	// Authorization/consent and the private UI retain their strict Origin rules.
	public := r.URL.Path == "/.well-known/oauth-authorization-server" || r.URL.Path == "/.well-known/oauth-protected-resource/mcp" || r.URL.Path == "/mcp03/oauth/register" || r.URL.Path == "/mcp03/oauth/token" || r.URL.Path == "/mcp03/oauth/revoke"
	if public {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		if r.Method == "OPTIONS" {
			w.WriteHeader(204)
			return
		}
	}
	a.mux.ServeHTTP(w, r)
}

// Start performs bounded public refresh and expiry cleanup on the existing
// process/pool. It does not publish, initialize, enable or change any authority.
func (a *App) Start(ctx context.Context) {
	a.once.Do(func() {
		go a.material.Run(ctx)
		if a.sample != nil {
			go a.sample.Run(ctx)
		}
		go func() {
			ticker := time.NewTicker(time.Minute)
			defer ticker.Stop()
			for {
				job, cancel := context.WithTimeout(ctx, 5*time.Second)
				var err error
				if EpochAllowed(a.file) {
					_, err = a.state.Prune(job)
					if a.sample != nil {
						_ = a.sample.Maintain(job)
					}
				} else {
					err = ErrConfig
				}
				cancel()
				if err == nil {
					a.maintenance.Lock()
					a.lastPrune = time.Now()
					a.maintenance.Unlock()
				}
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		}()
	})
}
func (a *App) maintenanceOK() bool {
	a.maintenance.RLock()
	defer a.maintenance.RUnlock()
	age := time.Since(a.lastPrune)
	return !a.lastPrune.IsZero() && age >= 0 && age <= 2*time.Minute
}
