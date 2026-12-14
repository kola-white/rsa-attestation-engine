package httpapi

import (
	"context"
	"database/sql"
	"encoding/hex"
	"log"
	"net/http"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/gin-gonic/gin"

	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/auth"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/buildinfo"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/config"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorapp"
	evtdb "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/db"
	evtmod "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evt"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/storage"
)

type Server struct {
	cfg              *config.Config
	db               *sql.DB
	s3               evidenceStore
	policy           storage.EvidencePolicy
	hmacKey          []byte
	issuanceVerifier *evtdb.IssuanceEngine
}

func NewRouter(cfg *config.Config) http.Handler {
	// --- Open DB (sql.DB) ----------------------------------------------------
	db, err := openRuntimeSQL(cfg.Auth.DBDSN)
	if err != nil {
		log.Fatalf("db open failed: %v", err)
	}
	if err := db.Ping(); err != nil {
		log.Fatalf("db ping failed: %v", err)
	}

	// --- Decode HMAC key ----------------------------------------------------
	hmacKey, err := hex.DecodeString(cfg.Auth.RefreshTokenHMACKey)
	if err != nil {
		log.Fatalf("invalid EVT_REFRESH_TOKEN_HMAC_KEY (must be hex): %v", err)
	}
	if len(hmacKey) < 32 {
		log.Fatalf("EVT_REFRESH_TOKEN_HMAC_KEY too short: got %d bytes, need >= 32", len(hmacKey))
	}

	// --- S3 -----------------------------------------------------------------
	s3, err := storage.NewS3Store(context.Background(), cfg.Spaces)
	if err != nil {
		log.Fatalf("s3 init failed: %v", err)
	}

	s := &Server{
		cfg:     cfg,
		db:      db,
		s3:      s3,
		policy:  storage.DefaultEvidencePolicy(),
		hmacKey: hmacKey,
	}

	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"ok": "true"})
	})

	mux.HandleFunc("GET /version", handleVersion)

	// Auth (EXCHANGE, REFRESH, LOGOUT)
	mux.HandleFunc("POST /auth/exchange", s.HandleAuthExchange)
	mux.HandleFunc("POST /auth/web/exchange", s.HandleAuthWebExchange)
	mux.HandleFunc("POST /auth/refresh", func(w http.ResponseWriter, r *http.Request) {
		log.Printf("[auth:refresh] called method=%s path=%s remote=%s", r.Method, r.URL.Path, r.RemoteAddr)
		s.HandleAuthRefresh(w, r)
	})
	mux.HandleFunc("/auth/logout", func(w http.ResponseWriter, r *http.Request) {
		log.Printf("[auth:logout] called method=%s path=%s remote=%s", r.Method, r.URL.Path, r.RemoteAddr)
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.HandleAuthLogout(w, r)
	})

	s.registerEvidenceRoutes(mux)

	// -----------------------------------------------------------------------
	// Phase 2 EVT (Gin module mounted into net/http mux)
	// -----------------------------------------------------------------------

	// 1) Create pgxpool for evtmod (your internal/db.DB is pgxpool-based)
	pool, err := openRuntimePGX(context.Background(), cfg.Auth.DBDSN)
	if err != nil {
		log.Fatalf("pgxpool init failed: %v", err)
	}
	log.Printf("database pool limits sql=%d pgx=%d", db.Stats().MaxOpenConnections, pool.Config().MaxConns)
	evtDB := &evtdb.DB{Pool: pool}
	s.issuanceVerifier = &evtdb.IssuanceEngine{DB: evtDB}
	evtModule, err := evtmod.NewModule(evtDB)
	if err != nil {
		log.Fatalf("evt module init failed: %v", err)
	}

	evtEngine := gin.New()
	evtEngine.Use(gin.Recovery())

	// ✅ global for ALL gin-served /v1/*
	evtEngine.Use(auth.GinRequireAuth(
		cfg.Auth.JWTSecret,
		cfg.Auth.Issuer,
		cfg.Auth.Audience,
	))

	v1 := evtEngine.Group("/v1")
	evtModule.Register(v1)
	// Server-authoritative outcome (must be behind Gin auth middleware)
	v1.POST("/verification/outcome", func(c *gin.Context) {
		s.HandleVerificationOutcome(c.Writer, c.Request)
	})

	mux.Handle("/v1/", evtEngine)

	legacy := withReqLog(withCORS(withRequestLimit(mux)))
	if cfg.ConnectorFile == "" {
		return legacy
	}
	connector, err := connectorapp.New(cfg.ConnectorFile, connectorapp.Dependencies{DB: db, Auth: cfg.Auth, KratosOrigin: cfg.Kratos.PublicBaseURL, Facts: s.issuanceVerifier, Version: buildinfo.GitSHA})
	if err != nil {
		log.Print("MCP03 unavailable; connector requests remain blocked")
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if connectorapp.Owns(r.URL.Path) {
				w.Header().Set("Cache-Control", "no-store")
				http.Error(w, "MCP03_NOT_READY", 503)
				return
			}
			legacy.ServeHTTP(w, r)
		})
	}
	connector.Start(context.Background())
	// Connector references, cookie/session data and private bodies bypass the
	// legacy request logger/CORS/one-MiB wrapper. Its own bounded handlers apply.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if connectorapp.Owns(r.URL.Path) {
			connector.ServeHTTP(w, r)
			return
		}
		legacy.ServeHTTP(w, r)
	})
}

func withReqLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("[req] %s %s remote=%s", r.Method, r.URL.Path, r.RemoteAddr)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) registerEvidenceRoutes(mux *http.ServeMux) {
	mux.Handle("POST /v1/cases/{caseId}/checks/{checkId}/evidence/review", RequireAuth(s.cfg.Auth, http.HandlerFunc(s.HandleClaimOnlyReview)))
	mux.Handle("GET /v1/evidence/checks", RequireAuth(s.cfg.Auth, http.HandlerFunc(s.HandleEvidenceChecks)))
	mux.Handle("GET /v1/cases/{caseId}/checks/{checkId}/evidence", RequireAuth(s.cfg.Auth, http.HandlerFunc(s.HandleEvidenceList)))
	mux.Handle("GET /v1/cases/{caseId}/checks/{checkId}/evidence/{uploadId}/download", RequireAuth(s.cfg.Auth, http.HandlerFunc(s.HandleEvidenceDownload)))
	mux.Handle("POST /v1/cases/{caseId}/checks/{checkId}/evidence/{uploadId}/review", RequireAuth(s.cfg.Auth, http.HandlerFunc(s.HandleEvidenceReview)))
	// Evidence contract paths:
	mux.Handle("POST /v1/cases/{caseId}/checks/{checkId}/evidence:init", RequireAuth(s.cfg.Auth, http.HandlerFunc(s.HandleEvidenceInit)))
	mux.Handle("POST /v1/cases/{caseId}/checks/{checkId}/evidence:complete", RequireAuth(s.cfg.Auth, http.HandlerFunc(s.HandleEvidenceComplete)))

	// Optional legacy aliases:
	mux.Handle("POST /v1/evidence/init", RequireAuth(s.cfg.Auth, http.HandlerFunc(s.HandleEvidenceInit)))
	mux.Handle("POST /v1/evidence/commit", RequireAuth(s.cfg.Auth, http.HandlerFunc(s.HandleEvidenceComplete)))
}
