// lifecycle-control is a fixed owner-only operation runner, never an API route.
// Authentication is the approved root SSH channel plus a dedicated fixed-mode
// Keychain broker. The existing migration credential arrives only on stdin.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	db "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/db"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evt"
	lc "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/lifecyclecontrol"
	"golang.org/x/sys/unix"
)

const directory = "/opt/cvera/operations/lifecycle-control"

type approval struct {
	Installation lc.Installation `json:"installation"`
	Plan         lc.Plan         `json:"plan"`
	ConsentFile  string          `json:"consentFile"`
	MandateFile  string          `json:"mandateFile"`
}
type configuration struct {
	DatabaseURL string `json:"databaseURL"` // username/CA/private hostname only; no password
	SignerPath  string `json:"signerPath"`
}

func read(path string, max int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, lc.ErrDenied
	}
	for p := filepath.Dir(path); ; p = filepath.Dir(p) {
		st, e := os.Lstat(p)
		if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm()&0022 != 0 {
			return nil, lc.ErrDenied
		}
		owner := st.Sys().(*syscall.Stat_t).Uid
		if owner != 0 && owner != uint32(os.Geteuid()) {
			return nil, lc.ErrDenied
		}
		if p == "/" {
			break
		}
	}
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, lc.ErrDenied
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0077 != 0 || st.Uid != uint32(os.Geteuid()) || st.Size > max {
		return nil, lc.ErrDenied
	}
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max {
		return nil, lc.ErrDenied
	}
	return b, nil
}
func write(path string, raw []byte) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".lifecycle-result-")
	if e != nil {
		return lc.ErrDenied
	}
	defer f.Close()
	defer os.Remove(f.Name())
	if _, e = f.Write(raw); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = os.Link(f.Name(), path); e != nil {
		return lc.ErrDenied
	}
	d, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func connection(raw, password string) (*pgxpool.Config, error) {
	u, e := url.Parse(raw)
	if e != nil || u.User == nil || u.User.Username() != "cvera_migration_admin" || u.Query().Get("sslmode") != "verify-full" || u.Query().Get("sslrootcert") != "/opt/cvera/infrastructure/postgresql/ca-certificate.crt" || u.Hostname() == "" || len(u.Hostname()) < 8 || u.Hostname()[:8] != "private-" || u.Path != "/evt" {
		return nil, lc.ErrDenied
	}
	if _, present := u.User.Password(); present {
		return nil, lc.ErrDenied
	}
	for key := range u.Query() {
		if key != "sslmode" && key != "sslrootcert" && key != "connect_timeout" && key != "application_name" {
			return nil, lc.ErrDenied
		}
	}
	c, e := pgxpool.ParseConfig(raw)
	if e != nil || c.ConnConfig.TLSConfig == nil || c.ConnConfig.TLSConfig.InsecureSkipVerify || c.ConnConfig.TLSConfig.RootCAs == nil || c.ConnConfig.TLSConfig.ServerName != u.Hostname() {
		return nil, lc.ErrDenied
	}
	c.ConnConfig.Password = password
	c.MaxConns = 1
	c.MinConns = 0
	c.MaxConnLifetime = 2 * time.Minute
	c.ConnConfig.ConnectTimeout = 10 * time.Second
	c.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		var principal string
		if e := conn.QueryRow(ctx, `SELECT session_user`).Scan(&principal); e != nil || principal != "cvera_migration_admin" {
			return lc.ErrDenied
		}
		_, e := conn.Exec(ctx, `SET ROLE cvera_data_owner; SET search_path=public; SET statement_timeout='60s'; SET lock_timeout='3s'; SET idle_in_transaction_session_timeout='70s'`)
		return e
	}
	return c, nil
}

// Keep signer selection owner-installed and finite; no arbitrary path, API input
// or credential lifetime override is accepted. Native registration and authority
// checks still decide eligibility for the exact consented lifecycle plan.
func approvedSignerPath(path string) bool {
	return path == "/opt/cvera/secrets/issuer-prod-2026-12.pem" ||
		path == "/opt/cvera/secrets/issuer-reviewer-2026-12-26.pem"
}

func run(ctx context.Context, args []string) error {
	if os.Geteuid() != 0 || len(args) != 2 || (args[0] != "execute" && args[0] != "reconcile" && args[0] != "check") {
		return lc.ErrDenied
	}
	id, e := uuid.Parse(args[1])
	if e != nil || id == uuid.Nil || id.String() != args[1] {
		return lc.ErrDenied
	}
	opdir := filepath.Join(directory, "operations", id.String())
	raw, e := read(filepath.Join(opdir, "approval.json"), 1<<20)
	if e != nil {
		return e
	}
	var a approval
	if json.Unmarshal(raw, &a) != nil || a.Plan.Operation.ID != id.String() || a.ConsentFile != "consent.json" || a.MandateFile != "mandate.json" {
		return lc.ErrDenied
	}
	consent, e := read(filepath.Join(opdir, a.ConsentFile), 1<<20)
	if e != nil {
		return e
	}
	mandate, e := read(filepath.Join(opdir, a.MandateFile), 1<<20)
	if e != nil {
		return e
	}
	if e = lc.Validate(a.Plan, a.Installation, consent, mandate, time.Now().UTC(), args[0] == "reconcile"); e != nil {
		return e
	}
	configRaw, e := read(filepath.Join(directory, "connection.json"), 16384)
	if e != nil {
		return e
	}
	var config configuration
	if json.Unmarshal(configRaw, &config) != nil || !approvedSignerPath(config.SignerPath) {
		return lc.ErrDenied
	}
	// No secret can enter argv, environment or output. The sole stdin schema is
	// a bounded credential from the fixed signed broker, never an operation plan.
	secret, e := io.ReadAll(io.LimitReader(os.Stdin, 4097))
	if e != nil || len(secret) > 4096 {
		return lc.ErrDenied
	}
	defer clear(secret)
	var delivery struct {
		Password string `json:"password"`
	}
	decoder := json.NewDecoder(bytes.NewReader(secret))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&delivery) != nil || delivery.Password == "" {
		return lc.ErrDenied
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return lc.ErrDenied
	}
	cfg, e := connection(config.DatabaseURL, delivery.Password)
	delivery.Password = ""
	if e != nil {
		return e
	}
	pool, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		return lc.ErrDenied
	}
	defer pool.Close()
	engine := &db.IssuanceEngine{DB: &db.DB{Pool: pool}, RequirePortable: true}
	if args[0] != "reconcile" && a.Plan.Operation.Action != "WITHDRAW_DERIVED" {
		st, e := os.Lstat(config.SignerPath)
		if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0037 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
			return lc.ErrDenied
		}
		engine.Signer, e = evt.NewAttestationSignerFromPEMPath(config.SignerPath)
		if e != nil {
			return lc.ErrDenied
		}
	}
	// Recheck the installed current decision bytes immediately before mutation.
	again, e := read(filepath.Join(opdir, "approval.json"), 1<<20)
	if e != nil || lc.Digest(again) != lc.Digest(raw) {
		return lc.ErrDenied
	}
	service := lc.Service{DB: engine.DB, Engine: engine}
	out, e := service.Run(ctx, a.Plan, a.Installation, consent, mandate, args[0])
	if e != nil {
		return e
	}
	if args[0] == "check" {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"operation": id.String(), "outcome": "PREFLIGHT_VALIDATED_NO_MUTATION"})
	}
	result, e := json.Marshal(out)
	if e != nil {
		return lc.ErrDenied
	}
	path := filepath.Join(opdir, "result.json")
	if old, e := read(path, 2<<20); e == nil {
		if lc.Digest(old) != lc.Digest(result) {
			// Reconciliation metadata can differ; committed artifact must not.
			var prior lc.Outcome
			if json.Unmarshal(old, &prior) != nil || prior.Issued != out.Issued || prior.Withdrawn != out.Withdrawn {
				return lc.ErrDenied
			}
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		// read intentionally hides filesystem details; distinguish absence only via
		// Lstat and still use O_EXCL for the actual immutable write.
		if _, stat := os.Lstat(path); !os.IsNotExist(stat) {
			return lc.ErrDenied
		}
		if write(path, result) != nil {
			return lc.ErrDenied
		}
	} else if write(path, result) != nil {
		return lc.ErrDenied
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"operation": id.String(), "outcome": "COMMITTED_RESULT_RETAINED", "reconciled": out.Reconciled, "credentialID": out.Issued.CredentialID, "withdrawn": out.Withdrawn})
}
func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	if run(ctx, os.Args[1:]) != nil {
		_, _ = os.Stderr.WriteString("Operation denied or uncertain; reconcile the original operation identity. No private diagnostics emitted.\n")
		os.Exit(1)
	}
}
