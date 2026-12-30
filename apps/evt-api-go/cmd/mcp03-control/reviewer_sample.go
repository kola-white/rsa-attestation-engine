package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"
	app "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorapp"
	ctl "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorcontrol"
	rs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/reviewersample"
)

// No network listener, new DB privilege, genuine issuance or automatic reset.
// Root/operator invokes this reviewed tool only inside a guarded production
// change. API runtime mounts these artifacts read-only.
func reviewerSample(ctx context.Context, command, configPath string, c app.FileConfig, output, fixturePath, receiptPath, account string) (string, error) {
	if command == "prepare-reviewer-sample" {
		id, e := uuid.Parse(account)
		if e != nil || id == uuid.Nil || id.String() != account || (c.ReviewerSample != nil && c.ReviewerSample.Account != account) || output == configPath || !filepath.IsAbs(receiptPath) || fixturePath == receiptPath {
			return "", ctl.ErrIntent
		}
		// One fixed, bounded generation; not an extension of genuine issuer policy.
		now := time.Now().UTC().Truncate(time.Second)
		fixture, e := rs.Generate(now.Add(-time.Minute), now.Add(90*24*time.Hour-time.Minute))
		if e != nil {
			return "", ctl.ErrIntent
		}
		key := func() (string, error) {
			v := make([]byte, 32)
			if _, e := io.ReadFull(rand.Reader, v); e != nil {
				return "", e
			}
			return base64.RawURLEncoding.EncodeToString(v), nil
		}
		a, e := key()
		if e != nil {
			return "", ctl.ErrIntent
		}
		b, e := key()
		if e != nil {
			return "", ctl.ErrIntent
		}
		c.ReviewerSample = &app.ReviewerSampleConfig{Enabled: true, Account: account, FixtureFile: fixturePath, InstallationFile: receiptPath, StateKey: a, ReferenceKey: b}
		if e = write(fixturePath, fixture); e != nil {
			return "", ctl.ErrIntent
		}
		if e = write(output, c); e != nil {
			return "", ctl.ErrIntent
		}
		if _, _, e = app.ControlConfig(output); e != nil {
			return "", ctl.ErrIntent
		}
		return "BOUNDED_SYNTHETIC_CONFIGURATION_PREPARED_NOT_INSTALLED", nil
	}
	if c.ReviewerSample == nil || !c.ReviewerSample.Enabled || os.Getenv("MCP03_OWNER_DB_URL") == "" {
		return "", ctl.ErrIntent
	}
	dsn, e := url.Parse(os.Getenv("MCP03_OWNER_DB_URL"))
	if e != nil || dsn.User == nil || dsn.User.Username() != "cvera_api_runtime" || dsn.Path != "/evt" {
		return "", ctl.ErrIntent
	}
	// Supplying the existing runtime DB URL avoids migration-admin credential
	// delivery. The existing owner() parser still enforces private TLS verify-full.
	db, e := owner(ctx)
	if e != nil {
		return "", ctl.ErrIntent
	}
	defer db.Close()
	runtime, e := app.ReviewerSampleOperator(ctx, configPath, db)
	if e != nil {
		return "", ctl.ErrIntent
	}
	marker, _ := runtime.Summary()["installation_sha256"].(string)
	target := c.ReviewerSample.InstallationFile
	intent := app.SampleInstallation{Profile: rs.Profile, InstallationSHA256: marker, Committed: false}
	_, e = os.Lstat(target + ".intent")
	var raw []byte
	create := false
	if os.IsNotExist(e) {
		// write(O_EXCL)+fsync records intent before DB mutation. Ambiguous retries
		// reconcile only; they never turn lost state into a new acceptance ledger.
		if e = write(target+".intent", intent); e != nil {
			return "", ctl.ErrIntent
		}
		create = true
	} else if e != nil {
		return "", ctl.ErrIntent
	} else {
		raw, e = read(target+".intent", 1024, true)
		var prior app.SampleInstallation
		if e != nil || json.Unmarshal(raw, &prior) != nil || prior != intent {
			return "", ctl.ErrIntent
		}
	}
	if _, e = runtime.Install(ctx, create); e != nil {
		return "", ctl.ErrIntent
	}
	receipt := intent
	receipt.Committed = true
	_, e = os.Lstat(target)
	if os.IsNotExist(e) {
		if e = write(target, receipt); e != nil {
			return "", ctl.ErrIntent
		}
	} else if e != nil {
		return "", ctl.ErrIntent
	} else {
		raw, e = read(target, 1024, true)
		var prior app.SampleInstallation
		if e != nil || json.Unmarshal(raw, &prior) != nil || prior != receipt {
			return "", ctl.ErrIntent
		}
	}
	if !runtime.Ready(ctx) {
		return "", ctl.ErrIntent
	}
	return "BOUNDED_SYNTHETIC_NAMESPACE_RECONCILED_NOT_DEPLOYED", nil
}
