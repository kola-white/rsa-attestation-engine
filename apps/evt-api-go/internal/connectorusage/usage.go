// Package connectorusage keeps bounded, encrypted daily transaction counters.
// It records no credentials, evidence, identities, IPs, tool arguments or claims.
package connectorusage

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	cs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorstate"
)

var ErrUsage = errors.New("USAGE_STATE_UNAVAILABLE")
var opaque = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
var evidence = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

type Cohort struct {
	Class       string `json:"class"`
	EvidenceRef string `json:"evidenceRef"`
}
type Daily struct {
	Contract    string            `json:"contract"`
	Day         string            `json:"day"`
	Class       string            `json:"class"`
	EvidenceRef string            `json:"evidenceRef,omitempty"`
	Integration string            `json:"integration"` // keyed pseudonym, never account/client name
	Events      map[string]uint64 `json:"events"`
}
type Recorder struct {
	state            cs.Store
	key              []byte
	generation, mode string
	cohorts          map[string]Cohort
}

func New(state cs.Store, key []byte, generation, mode string, cohorts map[string]Cohort) (*Recorder, error) {
	if state == nil || len(key) != 32 || len(generation) < 16 || (mode != "SYNTHETIC" && mode != "GENUINE") || len(cohorts) > 64 {
		return nil, ErrUsage
	}
	copyCohorts := map[string]Cohort{}
	for tenant, c := range cohorts {
		if !opaque.MatchString(tenant) || (c.Class != "INTERNAL" && c.Class != "EXTERNAL_REVIEWED") || !evidence.MatchString(c.EvidenceRef) {
			return nil, ErrUsage
		}
		copyCohorts[tenant] = c
	}
	return &Recorder{state: state, key: append([]byte(nil), key...), generation: generation, mode: mode, cohorts: copyCohorts}, nil
}
func (r *Recorder) pseudonym(tenant string) string {
	m := hmac.New(sha256.New, r.key)
	m.Write([]byte("cvera.mcp03.usage.v1\x00" + r.generation + "\x00" + tenant))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// Record must run inside the workflow's existing state transaction. A committed
// idempotent repeat does not call it again, so replay cannot inflate adoption.
func (r *Recorder) Record(ctx context.Context, event, tenant string, now time.Time) error {
	if !opaque.MatchString(tenant) {
		return ErrUsage
	}
	switch event {
	case "REQUEST_CREATED", "PRESENTATION_SUBMITTED", "PRESENTATION_DENIED", "VERIFICATION_ACCEPTED", "VERIFICATION_DENIED":
	default:
		return ErrUsage
	}
	c := Cohort{Class: "UNCLASSIFIED"}
	if r.mode == "SYNTHETIC" {
		c.Class = "SYNTHETIC"
	} else if known, ok := r.cohorts[tenant]; ok {
		c = known
	}
	day := now.UTC().Format("2006-01-02")
	integration := r.pseudonym(tenant)
	// Classification changes start a new bucket. They never relabel past events.
	evidenceHash := sha256.Sum256([]byte(c.EvidenceRef))
	key := integration + "/" + day + "/" + c.Class + "/" + base64.RawURLEncoding.EncodeToString(evidenceHash[:])
	record, e := r.state.Get(ctx, "usage", key)
	d := Daily{Contract: "cvera.mcp03.usage.v1", Day: day, Class: c.Class, EvidenceRef: c.EvidenceRef, Integration: integration, Events: map[string]uint64{}}
	if e == nil {
		d, e = parseDaily(record)
		if e != nil || !record.Active || d.Day != day || d.Class != c.Class || d.EvidenceRef != c.EvidenceRef || d.Integration != integration {
			return ErrUsage
		}
	} else if !errors.Is(e, cs.ErrNotFound) {
		return ErrUsage
	} else {
		end, e := time.Parse("2006-01-02", day)
		if e != nil {
			return ErrUsage
		}
		record = cs.Record{Kind: "usage", Key: key, Active: true, Expires: end.Add(8 * 24 * time.Hour)} // seven complete prior days plus current day
	}
	if d.Events[event] >= 1<<53 {
		return ErrUsage
	}
	d.Events[event]++
	record.Value, e = json.Marshal(d)
	if e != nil {
		return ErrUsage
	}
	if e = r.state.Put(ctx, record); e != nil {
		return ErrUsage
	}
	return nil
}
