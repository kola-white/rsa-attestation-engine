package main

import (
	"context"
	"encoding/json"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/config"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/storage"
	"net/url"
	"os"
	"time"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cfg := config.SpacesConfig{AccessKey: os.Getenv("DO_SPACES_KEY"), SecretKey: os.Getenv("DO_SPACES_SECRET"), Region: os.Getenv("DO_REGION"), Endpoint: os.Getenv("DO_ENDPOINT"), Bucket: os.Getenv("DO_SPACE")}
	if cfg.AccessKey == "" || cfg.SecretKey == "" || cfg.Region == "" || cfg.Endpoint == "" || cfg.Bucket == "" {
		os.Exit(2)
	}
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() != cfg.Region+".digitaloceanspaces.com" || u.Port() != "" || (u.Path != "" && u.Path != "/") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		os.Exit(2)
	}
	s, err := storage.NewS3Store(ctx, cfg)
	if err != nil {
		os.Exit(2)
	}
	r := s.ProbePublicationConditions(ctx)
	_ = json.NewEncoder(os.Stdout).Encode(r)
	if !r.CreateDenied || !r.StaleUpdateDenied || !r.UpdateAccepted || !r.CleanupConfirmed {
		os.Exit(1)
	}
}
