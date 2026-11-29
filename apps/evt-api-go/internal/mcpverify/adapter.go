// Package mcpverify adapts trusted synthetic transaction contexts to the existing
// engines. It has no API, database, network-fetch or signing dependencies.
package mcpverify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	hp "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/holderpresentation"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
	"golang.org/x/sys/unix"
	"golang.org/x/time/rate"
)

const MaxMessage = 2 << 20

var refPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
var ErrAccess = errors.New("TRANSACTION_UNAVAILABLE: use an authorized transaction reference")
var ErrState = errors.New("STATE_UNAVAILABLE: reconcile local state; do not blindly retry or reset")

type Arguments struct {
	Presentation   string `json:"presentation" jsonschema:"Holder-authorized presentation for this transaction; never a key or trust configuration"`
	TransactionRef string `json:"transactionRef" jsonschema:"Opaque reference supplied by the local verifier operator"`
}
type Transaction struct {
	Trust   pt.Input `json:"trust"`
	Context hp.Input `json:"context"`
}
type Config struct {
	Version   int    `json:"version"`
	Principal string `json:"principal"`
	// Synthetic clock only. Omit for the current system clock; never a tool input.
	VerificationTime *int64                 `json:"verificationTime,omitempty"`
	Transactions     map[string]Transaction `json:"transactions"`
}
type Result struct {
	Synthetic    bool      `json:"synthetic"`
	Verification hp.Result `json:"verification"`
}
type retained struct {
	Version   int             `json:"version"`
	Principal string          `json:"principal"`
	Trust     json.RawMessage `json:"trust"`
	Consumed  []string        `json:"consumed"`
}
type Adapter struct {
	configPath, stateDir string
	gate                 chan struct{}
	limiter              *rate.Limiter
}

func decode(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		return ErrState
	}
	var x any
	if d.Decode(&x) != io.EOF {
		return ErrState
	}
	return nil
}
func privateDir(dir string) error {
	if !filepath.IsAbs(dir) {
		return ErrState
	}
	s, e := os.Lstat(dir)
	if e != nil || !s.IsDir() || s.Mode().Perm()&0077 != 0 {
		return ErrState
	}
	var st unix.Stat_t
	if unix.Lstat(dir, &st) != nil || st.Uid != uint32(os.Geteuid()) {
		return ErrState
	}
	return nil
}
func readPrivate(path string, max int64) ([]byte, error) {
	if !filepath.IsAbs(path) || privateDir(filepath.Dir(path)) != nil {
		return nil, ErrState
	}
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, ErrState
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	s, e := f.Stat()
	if e != nil || !s.Mode().IsRegular() || s.Mode().Perm()&0077 != 0 || s.Size() > max {
		return nil, ErrState
	}
	var st unix.Stat_t
	if unix.Fstat(int(f.Fd()), &st) != nil || st.Uid != uint32(os.Geteuid()) {
		return nil, ErrState
	}
	raw, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(raw)) > max {
		return nil, ErrState
	}
	return raw, nil
}
func config(path string) (Config, error) {
	var c Config
	raw, e := readPrivate(path, 16<<20)
	if e != nil || decode(raw, &c) != nil {
		return c, ErrState
	}
	if c.Version != 1 || len(c.Principal) < 1 || len(c.Principal) > 128 || len(c.Transactions) < 1 || len(c.Transactions) > 128 {
		return c, ErrState
	}
	if c.VerificationTime != nil && (*c.VerificationTime <= 0 || *c.VerificationTime > 9007199254740991) {
		return c, ErrState
	}
	for id, t := range c.Transactions {
		if !refPattern.MatchString(id) || !t.Trust.Anchor.Synthetic || !t.Trust.Policy.AllowSynthetic || t.Context.Presentation != "" || t.Context.Consent != nil || t.Context.Base.Credential != t.Trust.Credential {
			return c, ErrState
		}
	}
	return c, nil
}

// Initialize is an explicit operator action in a new private directory. Missing
// state is NEVER recreated during normal server startup or verification.
func Initialize(configPath, dir string) error {
	c, e := config(configPath)
	if e != nil || privateDir(dir) != nil {
		return ErrState
	}
	snapshot, _ := pt.NewState().Snapshot()
	r := retained{1, c.Principal, snapshot, []string{}}
	raw, _ := json.Marshal(r)
	f, e := os.OpenFile(filepath.Join(dir, "state.json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return ErrState
	}
	if _, e = f.Write(raw); e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil || ce != nil {
		return ErrState
	}
	return syncDir(dir)
}
func New(configPath, dir string) (*Adapter, error) {
	if _, e := config(configPath); e != nil {
		return nil, e
	}
	if privateDir(dir) != nil {
		return nil, ErrState
	}
	if _, e := readPrivate(filepath.Join(dir, "state.json"), 20<<20); e != nil {
		return nil, e
	}
	return &Adapter{configPath, dir, make(chan struct{}, 1), rate.NewLimiter(16, 64)}, nil
}
func syncDir(dir string) error {
	f, e := os.Open(dir)
	if e != nil {
		return ErrState
	}
	defer f.Close()
	if f.Sync() != nil {
		return ErrState
	}
	return nil
}

func (a *Adapter) Verify(ctx context.Context, args Arguments) (Result, error) {
	if !a.limiter.Allow() {
		return Result{}, errors.New("RATE_LIMITED: local capacity exceeded; reconcile earlier calls before retrying")
	}
	select {
	case a.gate <- struct{}{}:
		defer func() { <-a.gate }()
	default:
		return Result{}, errors.New("BUSY: another local verification is running")
	}
	if ctx.Err() != nil {
		return Result{}, errors.New("CANCELLED: no result available")
	}
	if len(args.Presentation) < 1 || len(args.Presentation) > 1<<20 || !refPattern.MatchString(args.TransactionRef) {
		return Result{}, ErrAccess
	}
	c, e := config(a.configPath)
	if e != nil {
		return Result{}, e
	}
	t, ok := c.Transactions[args.TransactionRef]
	if !ok {
		return Result{}, ErrAccess
	}
	// The lock is per verifier principal/store, not per MCP connection. Atomic
	// directory creation coordinates threads and separate server processes.
	lock := filepath.Join(a.stateDir, "operation.lock")
	if os.Mkdir(lock, 0700) != nil {
		return Result{}, ErrState
	}
	unlock := false
	defer func() {
		if unlock {
			_ = os.Remove(lock)
		}
	}()
	raw, e := readPrivate(filepath.Join(a.stateDir, "state.json"), 20<<20)
	if e != nil {
		return Result{}, ErrState
	}
	var r retained
	if decode(raw, &r) != nil || r.Version != 1 || r.Principal != c.Principal {
		return Result{}, ErrState
	}
	state, e := pt.RestoreState(r.Trust)
	if e != nil {
		return Result{}, ErrState
	}
	replay, e := hp.RestoreStore(r.Consumed)
	if e != nil || len(r.Consumed) >= 10000 {
		return Result{}, ErrState
	}
	now := time.Now().Unix()
	if c.VerificationTime != nil {
		now = *c.VerificationTime
	}
	t.Trust.Policy.Now = now
	t.Context.Base.Policy.Now = now
	t.Context.Base.Policy.ExpectedSubject = t.Trust.Policy.ExpectedSubject
	t.Context.Presentation = args.Presentation
	// Existing adapter enforces credential/policy identity and synthetic boundary.
	result := hp.VerifyWithEvaluator(t.Context, replay, pt.BindEvaluator(t.Trust, state))
	r.Trust, e = state.Snapshot()
	if e != nil || len(r.Trust) > 16<<20 {
		return Result{}, ErrState
	}
	r.Consumed = replay.Consumed()
	sort.Strings(r.Consumed)
	raw, e = json.Marshal(r)
	if e != nil || len(raw) > 20<<20 {
		return Result{}, ErrState
	}
	next := filepath.Join(a.stateDir, "state.next")
	f, e := os.OpenFile(next, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return Result{}, ErrState
	}
	_, we := f.Write(raw)
	se := f.Sync()
	ce := f.Close()
	if we != nil || se != nil || ce != nil {
		return Result{}, ErrState
	}
	if os.Rename(next, filepath.Join(a.stateDir, "state.json")) != nil || syncDir(a.stateDir) != nil {
		return Result{}, ErrState
	}
	// Return success only after durable replay and high-water-state persistence.
	unlock = true
	return Result{Synthetic: true, Verification: result}, nil
}
