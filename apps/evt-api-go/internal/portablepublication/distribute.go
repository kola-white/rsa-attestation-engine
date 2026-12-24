package portablepublication

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"reflect"
	"regexp"
	"strconv"
	"strings"

	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
)

// ObjectStore uses origin reads, bounded to pt.MaxBytes. Revision is an opaque
// store ETag, not a cryptographic integrity assertion. Put must implement an
// atomic create-if-absent (empty expected revision) or compare-and-swap. A store
// without these semantics is unsupported; never emulate them with GET then PUT.
type ObjectStore interface {
	Get(context.Context, string) (Object, error)
	Put(context.Context, string, []byte, string, string) error
}
type Object struct {
	Body     []byte
	Revision string
}

var ErrAbsent = errors.New("publication_object_absent")
var ErrDistribution = errors.New("portable_publication_distribution_unconfirmed")
var versionFile = regexp.MustCompile(`^versions/(trust|status)-([1-9][0-9]*)\.jwt$`)

type Pointer struct {
	TrustFile  string `json:"trustFile"`
	StatusFile string `json:"statusFile"`
}

func (p Pointer) version() (int64, bool) {
	t, s := versionFile.FindStringSubmatch(p.TrustFile), versionFile.FindStringSubmatch(p.StatusFile)
	if len(t) != 3 || len(s) != 3 || t[1] != "trust" || s[1] != "status" || t[2] != s[2] {
		return 0, false
	}
	v, err := strconv.ParseInt(t[2], 10, 64)
	return v, err == nil && v > 0 && v <= maximumVersion
}
func get(ctx context.Context, store ObjectStore, key string) (Object, error) {
	o, err := store.Get(ctx, key)
	if err == nil && (len(o.Body) == 0 || len(o.Body) > pt.MaxBytes || o.Revision == "") {
		return Object{}, ErrDistribution
	}
	return o, err
}

// cas reconciles even a successful write through read-back. A timeout, conflict
// or lost response is successful only if the origin contains the exact intended
// bytes; otherwise retain the durable pending intent for explicit retry.
func cas(ctx context.Context, store ObjectStore, key string, body []byte, mime, revision string) error {
	_ = store.Put(ctx, key, body, mime, revision)
	o, err := get(ctx, store, key)
	if err != nil || string(o.Body) != string(body) {
		return ErrDistribution
	}
	return nil
}
func immutable(ctx context.Context, store ObjectStore, key, body string) error {
	o, err := get(ctx, store, key)
	if err == nil {
		if string(o.Body) == body {
			return nil
		}
		return ErrDistribution
	}
	if !errors.Is(err, ErrAbsent) {
		return ErrDistribution
	}
	return cas(ctx, store, key, []byte(body), "application/jwt", "")
}

func advances(next, old pt.PublicationMetadata) bool {
	if next.StatusURI != old.StatusURI || next.StatusIssuer != old.StatusIssuer || next.TrustVersion < old.TrustVersion || next.StatusVersion < old.StatusVersion || next.TrustIat < old.TrustIat || next.StatusIat < old.StatusIat || len(next.StatusBits) != len(old.StatusBits) {
		return false
	}
	for i, b := range old.StatusBits {
		if b&^next.StatusBits[i] != 0 {
			return false
		}
	}
	return true
}

// Distribute publishes only already-committed public bytes. The caller must hold
// the single publisher lease and durably mark the intent attempted before this
// function. It returns success only after origin read-back. Pending stale bytes
// may be reconciled (historical=true), then immediately superseded with a fresh
// snapshot; this does not establish current credential reliance.
func Distribute(ctx context.Context, store ObjectStore, prefix string, packet Packet, anchor pt.Anchor, policy pt.Policy, historical bool) error {
	return distribute(ctx, store, prefix, packet, anchor, policy, historical, nil)
}

// Predecessor is explicit protected publisher configuration, never a root from
// an origin, credential or request. It binds one successor to the exact last
// predecessor bytes. The ordinary distribution path has no root fallback.
type Predecessor struct {
	Contract  string    `json:"contract"`
	Successor pt.Anchor `json:"successor"`
	Anchor    pt.Anchor `json:"anchor"`
	Trust     string    `json:"trust"`
	Status    string    `json:"status"`
}

func DistributeTransition(ctx context.Context, store ObjectStore, prefix string, packet Packet, anchor pt.Anchor, policy pt.Policy, historical bool, previous Predecessor) error {
	return distribute(ctx, store, prefix, packet, anchor, policy, historical, &previous)
}

func distribute(ctx context.Context, store ObjectStore, prefix string, packet Packet, anchor pt.Anchor, policy pt.Policy, historical bool, previous *Predecessor) error {
	if store == nil || prefix == "" || path.Clean(prefix) != prefix || strings.HasPrefix(prefix, "/") || strings.Contains(prefix, "\\") || strings.HasPrefix(prefix, "..") {
		return ErrDistribution
	}
	trust, status := packet.Trust.JWS, packet.Status.JWS
	next, err := pt.InspectPublication(trust, status, anchor, policy, historical)
	if err != nil || next.TrustVersion != next.StatusVersion {
		return ErrDistribution
	}
	var predecessor pt.PublicationMetadata
	if previous != nil {
		if previous.Contract != "cvera.publication-predecessor.v1" || !reflect.DeepEqual(previous.Successor, anchor) || previous.Anchor.Issuer != anchor.Issuer || previous.Anchor.Synthetic != anchor.Synthetic || previous.Anchor.KID == anchor.KID || previous.Anchor.Key.N == anchor.Key.N {
			return ErrDistribution
		}
		predecessor, err = pt.InspectPublication(previous.Trust, previous.Status, previous.Anchor, policy, true)
		if err != nil || predecessor.TrustVersion != predecessor.StatusVersion || predecessor.TrustVersion >= next.TrustVersion || !advances(next, predecessor) {
			return ErrDistribution
		}
	}
	inspectPrevious := func(t, s string) (pt.PublicationMetadata, error) {
		if previous != nil && t == previous.Trust && s == previous.Status {
			return predecessor, nil
		}
		return pt.InspectPublication(t, s, anchor, policy, true)
	}
	key := func(name string) string { return prefix + "/" + name }
	pointerKey := key("latest.json")
	previousPointer, err := get(ctx, store, pointerKey)
	revision := ""
	if err == nil {
		var p Pointer
		decoder := json.NewDecoder(strings.NewReader(string(previousPointer.Body)))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&p) != nil {
			return ErrDistribution
		}
		// Canonical exact shape; reject trailing values and duplicate keys too.
		canonical, _ := json.Marshal(p)
		if strings.TrimSpace(string(previousPointer.Body)) != string(canonical) {
			return ErrDistribution
		}
		v, ok := p.version()
		if !ok || v > next.TrustVersion {
			return ErrDistribution
		}
		t, e1 := get(ctx, store, key(p.TrustFile))
		s, e2 := get(ctx, store, key(p.StatusFile))
		if e1 != nil || e2 != nil {
			return ErrDistribution
		}
		old, e := inspectPrevious(string(t.Body), string(s.Body))
		if e != nil || old.TrustVersion != v || old.StatusVersion != v || !advances(next, old) {
			return ErrDistribution
		}
		if v == next.TrustVersion && (string(t.Body) != trust || string(s.Body) != status) {
			return ErrDistribution
		}
		revision = previousPointer.Revision
	} else if !errors.Is(err, ErrAbsent) {
		return ErrDistribution
	}
	p := Pointer{TrustFile: fmt.Sprintf("versions/trust-%d.jwt", next.TrustVersion), StatusFile: fmt.Sprintf("versions/status-%d.jwt", next.StatusVersion)}
	if immutable(ctx, store, key(p.TrustFile), trust) != nil || immutable(ctx, store, key(p.StatusFile), status) != nil {
		return ErrDistribution
	}
	// Stable raw JWT aliases support the configured trust/status URIs. They are
	// individually atomic, not a multi-object transaction. Consumers must still
	// authenticate each artifact and enforce independent freshness/version floors;
	// latest.json is the atomic bulk acquisition view. A partial alias write is
	// reconciled only against the exact durable intent, never inferred successful.
	ta, te := get(ctx, store, key("trust.jwt"))
	sa, se := get(ctx, store, key("status.jwt"))
	if te == nil && se == nil {
		old, e := inspectPrevious(string(ta.Body), string(sa.Body))
		// An interrupted root transition can leave one alias at the successor
		// and the other at its EXACT predecessor. Reconcile that durable intent;
		// no third artifact or unrelated historical root is accepted here.
		if e != nil && previous != nil && (string(ta.Body) == trust || string(ta.Body) == previous.Trust) && (string(sa.Body) == status || string(sa.Body) == previous.Status) {
			old, e = predecessor, nil
		}
		if e != nil || !advances(next, old) || (old.TrustVersion == next.TrustVersion && string(ta.Body) != trust) || (old.StatusVersion == next.StatusVersion && string(sa.Body) != status) {
			return ErrDistribution
		}
	} else {
		if (te != nil && !errors.Is(te, ErrAbsent)) || (se != nil && !errors.Is(se, ErrAbsent)) || (te == nil && string(ta.Body) != trust) || (se == nil && string(sa.Body) != status) {
			return ErrDistribution
		}
	}
	if string(ta.Body) != trust && cas(ctx, store, key("trust.jwt"), []byte(trust), "application/jwt", ta.Revision) != nil {
		return ErrDistribution
	}
	if string(sa.Body) != status && cas(ctx, store, key("status.jwt"), []byte(status), "application/jwt", sa.Revision) != nil {
		return ErrDistribution
	}
	body, _ := json.Marshal(p)
	if err = cas(ctx, store, pointerKey, body, "application/json", revision); err != nil {
		return err
	}
	return nil
}
