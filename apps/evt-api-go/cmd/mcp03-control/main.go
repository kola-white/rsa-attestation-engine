// mcp03-control is an explicit owner-only preparation/installation tool. It has
// no listener, activation command or issuer capability and is never run at API startup.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"golang.org/x/sys/unix"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	app "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorapp"
	ctl "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorcontrol"
	cs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorstate"
	cu "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorusage"
	pa "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/presentationaccess"
)

func read(path string, max int64, private bool) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, ctl.ErrIntent
	}
	if private {
		parent, e := os.Lstat(filepath.Dir(path))
		if e != nil || !parent.IsDir() || parent.Mode().Perm()&0077 != 0 {
			return nil, ctl.ErrIntent
		}
	}
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, ctl.ErrIntent
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size > max || (private && (st.Mode&0077 != 0 || (os.Geteuid() != 0 && st.Uid != uint32(os.Geteuid())))) {
		return nil, ctl.ErrIntent
	}
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max {
		return nil, ctl.ErrIntent
	}
	return b, nil
}
func write(path string, v any) error {
	if !filepath.IsAbs(path) {
		return ctl.ErrIntent
	}
	dir, e := os.Lstat(filepath.Dir(path))
	if e != nil || !dir.IsDir() || dir.Mode().Perm()&0077 != 0 {
		return ctl.ErrIntent
	}
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return ctl.ErrIntent
	}
	defer f.Close()
	if e = json.NewEncoder(f).Encode(v); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	d, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func owner(ctx context.Context) (*sql.DB, error) {
	dsn := os.Getenv("MCP03_OWNER_DB_URL")
	var password string
	if dsn == "" {
		// Fixed-purpose Mac broker delivery, following the accepted lifecycle
		// channel. Never modify the existing DB credential helper allowlist.
		if os.Geteuid() != 0 {
			return nil, ctl.ErrIntent
		}
		raw, e := read("/opt/cvera/operations/mcp03-owner-control/connection.json", 16384, true)
		if e != nil {
			return nil, ctl.ErrIntent
		}
		var connection struct {
			DatabaseURL string `json:"databaseURL"`
			SignerPath  string `json:"signerPath"`
		}
		if json.Unmarshal(raw, &connection) != nil {
			return nil, ctl.ErrIntent
		}
		dsn = connection.DatabaseURL
		var delivery struct {
			Password string `json:"password"`
		}
		d := json.NewDecoder(io.LimitReader(os.Stdin, 16385))
		d.DisallowUnknownFields()
		if d.Decode(&delivery) != nil || d.Decode(new(any)) != io.EOF || len(delivery.Password) < 1 || len(delivery.Password) > 4096 {
			return nil, ctl.ErrIntent
		}
		password = delivery.Password
	}
	u, e := url.Parse(dsn)
	if e != nil || !strings.HasPrefix(u.Hostname(), "private-") || u.Query().Get("sslmode") != "verify-full" || u.Query().Get("sslrootcert") == "" {
		return nil, ctl.ErrIntent
	}
	c, e := pgx.ParseConfig(dsn)
	if e != nil || c.TLSConfig == nil || c.TLSConfig.InsecureSkipVerify || c.TLSConfig.RootCAs == nil || c.TLSConfig.ServerName != u.Hostname() {
		return nil, ctl.ErrIntent
	}
	if password != "" {
		if u.User == nil || u.User.Username() != "cvera_migration_admin" || u.Path != "/evt" || u.Query().Get("sslrootcert") != "/opt/cvera/infrastructure/postgresql/ca-certificate.crt" {
			return nil, ctl.ErrIntent
		}
		if _, present := u.User.Password(); present {
			return nil, ctl.ErrIntent
		}
		for key := range u.Query() {
			if key != "sslmode" && key != "sslrootcert" && key != "connect_timeout" && key != "application_name" {
				return nil, ctl.ErrIntent
			}
		}
		c.Password = password
		if c.RuntimeParams == nil {
			c.RuntimeParams = map[string]string{}
		}
		c.RuntimeParams["application_name"] = "cvera-mcp03-owner-control"
	}
	db := stdlib.OpenDB(*c)
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(2 * time.Minute)
	if e = db.PingContext(ctx); e != nil {
		db.Close()
		return nil, ctl.ErrIntent
	}
	return db, nil
}
func run(ctx context.Context, args []string) (string, error) {
	if len(args) == 0 {
		return "", ctl.ErrIntent
	}
	f := flag.NewFlagSet("mcp03-control", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	configPath := f.String("config", "", "protected operator configuration")
	trustPath := f.String("trust", "", "public signed trust file")
	statusPath := f.String("status", "", "public signed status file")
	intentPath := f.String("intent", "", "protected initial-state intent")
	output := f.String("out", "", "new protected intent output")
	nextConfigPath := f.String("next-config", "", "prepared protected recovery configuration")
	archivePath := f.String("archive", "", "protected encrypted recovery archive")
	checkpointPath := f.String("checkpoint", "", "protected independent public trust checkpoint")
	heldPath := f.String("held-intent", "", "prepared protected held-recovery intent")
	previousTrustPath := f.String("previous-trust", "", "exact predecessor public trust")
	previousStatusPath := f.String("previous-status", "", "exact predecessor public status")
	sampleAccount := f.String("sample-account", "", "existing dedicated reviewer account UUID")
	sampleFixture := f.String("sample-fixture", "", "new protected sample fixture")
	operation := f.String("operation", "", "installed bounded owner operation UUID")
	if f.Parse(args[1:]) != nil || f.NArg() != 0 {
		return "", ctl.ErrIntent
	}
	c, key, e := app.ControlConfig(*configPath)
	if e != nil {
		return "", ctl.ErrIntent
	}
	if args[0] == "prepare-reviewer-sample" || args[0] == "install-reviewer-sample" {
		return reviewerSample(ctx, args[0], *configPath, c, *output, *sampleFixture, *checkpointPath, *sampleAccount)
	}
	if args[0] == "validate-config" {
		// Existing strict native consumer only; no DB access, state installation,
		// publication, activation, issuance or historical-state initialization.
		return "PROTECTED_CONFIG_STRUCTURALLY_VALID_NOT_ACTIVATED", nil
	}
	if args[0] == "prepare-anchor-transition" || args[0] == "execute-anchor-transition" || args[0] == "apply-anchor-transition" || args[0] == "reconcile-anchor-transition" {
		return anchorTransition(ctx, args[0], c, key, *nextConfigPath, *archivePath, *intentPath, *output, *previousTrustPath, *previousStatusPath, *trustPath, *statusPath, *operation)
	}
	if args[0] == "prepare-recovery" {
		next, plan, e := ctl.PrepareRecovery(c)
		if e != nil {
			return "", e
		}
		if e = write(*nextConfigPath, next); e != nil {
			return "", e
		}
		if e = write(*output, plan); e != nil {
			return "", e
		}
		return "RECOVERY_PREPARED_NOT_APPLIED", nil
	}
	if args[0] == "usage-summary" {
		if !app.EpochAllowed(c) {
			return "", ctl.ErrIntent
		}
		db, e := owner(ctx)
		if e != nil {
			return "", e
		}
		defer db.Close()
		state, e := cs.NewSQL(db, key, c.Epoch)
		if e != nil {
			return "", e
		}
		records, e := state.OwnerUsage(ctx)
		if e != nil {
			return "", e
		}
		summary, e := cu.Summarize(records)
		if e != nil {
			return "", e
		}
		if e = write(*output, summary); e != nil {
			return "", e
		}
		return "PRIVATE_USAGE_SUMMARY_RETAINED", nil
	}
	if args[0] == "reconcile-recovery-preparation" {
		next, _, e := app.ControlConfig(*nextConfigPath)
		if e != nil {
			return "", ctl.ErrIntent
		}
		plan, e := ctl.RecoveryPlanFor(c, next)
		if e != nil {
			return "", e
		}
		if e = write(*output, plan); e != nil {
			return "", e
		}
		return "RECOVERY_PREPARATION_RECONCILED_NOT_APPLIED", nil
	}
	if args[0] == "checkpoint-held-trust" {
		db, e := owner(ctx)
		if e != nil {
			return "", e
		}
		defer db.Close()
		state, e := cs.NewSQL(db, key, c.Epoch)
		if e != nil {
			return "", e
		}
		a, e := state.CaptureHeld(ctx)
		if e != nil {
			return "", e
		}
		checkpoint, e := state.RecoveryTrust(a, pa.ProfileStateKey(c.Trust))
		if e != nil {
			return "", e
		}
		if e = write(*output, json.RawMessage(checkpoint)); e != nil {
			return "", e
		}
		return "HELD_PUBLIC_TRUST_CHECKPOINT_RETAINED", nil
	}
	if args[0] == "fence-recovery" {
		next, _, e := app.ControlConfig(*nextConfigPath)
		if e != nil {
			return "", ctl.ErrIntent
		}
		b, e := read(*intentPath, 32768, true)
		if e != nil {
			return "", e
		}
		var plan ctl.RecoveryPlan
		d := json.NewDecoder(strings.NewReader(string(b)))
		d.DisallowUnknownFields()
		if d.Decode(&plan) != nil || d.Decode(new(any)) != io.EOF || ctl.ValidateRecovery(c, next, plan) != nil {
			return "", ctl.ErrIntent
		}
		if e = ctl.WriteFence(c, next); e != nil {
			return "", e
		}
		db, e := owner(ctx)
		if e != nil {
			return "", e
		}
		defer db.Close()
		state, e := cs.NewSQL(db, key, c.Epoch)
		if e != nil {
			return "", e
		}
		if e = state.HoldOwner(ctx); e != nil {
			return "", e
		}
		return "FENCED_NOT_RESTORED", nil
	}
	if args[0] == "capture-recovery" || args[0] == "prepare-held-recovery" || args[0] == "apply-held-recovery" || args[0] == "reconcile-held-recovery" {
		next, nextKey, e := app.ControlConfig(*nextConfigPath)
		if e != nil {
			return "", ctl.ErrIntent
		}
		var plan ctl.RecoveryPlan
		if e = readJSON(*intentPath, 32768, &plan); e != nil || ctl.ValidateRecovery(c, next, plan) != nil || !app.EpochAllowed(next) {
			return "", ctl.ErrIntent
		}
		db, e := owner(ctx)
		if e != nil {
			return "", e
		}
		defer db.Close()
		source, e := cs.NewSQL(db, key, c.Epoch)
		if e != nil {
			return "", e
		}
		if args[0] == "capture-recovery" {
			a, e := source.CaptureHeld(ctx)
			if e != nil {
				return "", e
			}
			if e = write(*output, a); e != nil {
				return "", e
			}
			return "ENCRYPTED_NAMESPACE_CAPTURED_HELD", nil
		}
		var archive cs.RecoveryArchive
		if e = readJSON(*archivePath, 512<<20, &archive); e != nil {
			return "", e
		}
		if args[0] == "prepare-held-recovery" {
			checkpoint, e := read(*checkpointPath, 2<<20, true)
			if e != nil {
				return "", e
			}
			t, e := read(*trustPath, 1<<20, false)
			if e != nil {
				return "", e
			}
			s, e := read(*statusPath, 1<<20, false)
			if e != nil {
				return "", e
			}
			in, e := ctl.PrepareHeld(c, next, source, archive, checkpoint, strings.TrimSpace(string(t)), strings.TrimSpace(string(s)))
			if e != nil {
				return "", e
			}
			if e = write(*output, in); e != nil {
				return "", e
			}
			return "HELD_RECOVERY_PREPARED_NOT_APPLIED", nil
		}
		var in ctl.HeldRecovery
		if e = readJSON(*heldPath, 8<<20, &in); e != nil {
			return "", e
		}
		reconcile := args[0] == "reconcile-held-recovery"
		if e = ctl.ValidateHeld(c, next, source, archive, in, reconcile); e != nil {
			return "", e
		}
		target, e := cs.NewSQL(db, nextKey, next.Epoch)
		if e != nil {
			return "", e
		}
		return source.RecoverHeld(ctx, target, archive, pa.ProfileStateKey(c.Trust), in.Snapshot, reconcile)
	}
	if args[0] == "prepare-initial" {
		t, e := read(*trustPath, 1<<20, false)
		if e != nil {
			return "", e
		}
		s, e := read(*statusPath, 1<<20, false)
		if e != nil {
			return "", e
		}
		in, e := ctl.PrepareInitial(c, strings.TrimSpace(string(t)), strings.TrimSpace(string(s)))
		if e != nil {
			return "", e
		}
		if e = write(*output, in); e != nil {
			return "", e
		}
		return "PREPARED_NOT_APPLIED", nil
	}
	if args[0] != "install-initial" && args[0] != "reconcile-initial" {
		return "", ctl.ErrIntent
	}
	raw, e := read(*intentPath, 4<<20, true)
	if e != nil {
		return "", e
	}
	var in ctl.InitialIntent
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF {
		return "", ctl.ErrIntent
	}
	if e = ctl.ValidateInitial(c, in, args[0] == "reconcile-initial"); e != nil {
		return "", e
	}
	db, e := owner(ctx)
	if e != nil {
		return "", e
	}
	defer db.Close()
	state, e := cs.NewSQL(db, key, c.Epoch)
	if e != nil {
		return "", e
	}
	if args[0] == "reconcile-initial" {
		return state.ReconcileInitial(ctx, in.ProfileKey, in.Snapshot)
	}
	return state.InstallInitial(ctx, in.ProfileKey, in.Snapshot)
}
func readJSON(path string, max int64, v any) error {
	b, e := read(path, max, true)
	if e != nil {
		return e
	}
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		return ctl.ErrIntent
	}
	return nil
}
func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out, e := run(ctx, os.Args[1:])
	if e != nil || out == "" {
		_ = json.NewEncoder(os.Stderr).Encode(map[string]string{"outcome": "OWNER_OPERATION_UNCONFIRMED", "instruction": "Preserve the intent and reconcile; do not reset, activate or retry with fresh state."})
		os.Exit(1)
	}
	_ = json.NewEncoder(os.Stdout).Encode(map[string]string{"outcome": out, "genuineActivation": "NOT_REQUESTED", "issuancePermissions": "UNCHANGED"})
}
