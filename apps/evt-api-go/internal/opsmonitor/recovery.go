// Package opsmonitor produces metadata-only operational observations. It does
// not run backups, change monitoring schedules, or authorize application work.
package opsmonitor

import (
	"encoding/json"
	"io"
	"math"
	"time"
)

type State int

const (
	Healthy State = iota
	Unhealthy
	Stale
	Unavailable
	Unmonitored
)

type Observation struct {
	State  State
	Reason string // Fixed operational category; never a source error or payload.
}

// The native ir06 health producer writes this schema. Optional pointers prevent
// missing booleans/numbers from being silently interpreted as successful checks.
type recoveryHealth struct {
	Healthy                 *bool    `json:"healthy"`
	ObservedAt              string   `json:"observed_at"`
	AgeSeconds              *float64 `json:"age_seconds"`
	CiphertextIntegrity     *bool    `json:"ciphertext_integrity"`
	ID                      string   `json:"id"`
	Classification          string   `json:"classification"`
	CrossDatabaseAtomic     *bool    `json:"cross_database_atomic"`
	MacAvailabilityRequired *bool    `json:"Mac_availability_required"`
}

// Recovery observes existing health evidence only. An active exporter cannot
// make stale evidence fresh: backup age advances from the native observation,
// independently of the export time. These limits preserve ir06's 900s guard and
// bound observation delay for its existing 120s health schedule.
func Recovery(r io.Reader, now time.Time, reviewRequired bool) Observation {
	bad := Observation{Unavailable, "SOURCE_UNAVAILABLE"}
	if r == nil || now.IsZero() {
		return bad
	}
	d := json.NewDecoder(io.LimitReader(r, 4097))
	d.DisallowUnknownFields()
	var h recoveryHealth
	if d.Decode(&h) != nil || d.Decode(new(any)) != io.EOF || h.Healthy == nil || h.AgeSeconds == nil || h.CiphertextIntegrity == nil || h.ID == "" || h.Classification != "production" {
		return bad
	}
	if reviewRequired {
		return Observation{Unhealthy, "REVIEW_REQUIRED"}
	}
	observed, err := time.Parse(time.RFC3339Nano, h.ObservedAt)
	if err != nil || observed.After(now) || math.IsNaN(*h.AgeSeconds) || math.IsInf(*h.AgeSeconds, 0) || *h.AgeSeconds < 0 {
		return bad
	}
	if !*h.CiphertextIntegrity {
		return Observation{Unhealthy, "INTEGRITY_FAILED"}
	}
	elapsed := now.Sub(observed).Seconds()
	if elapsed > 300 {
		return Observation{Stale, "OBSERVATION_STALE"}
	}
	if *h.AgeSeconds+elapsed > 900 {
		return Observation{Stale, "BACKUP_STALE"}
	}
	if !*h.Healthy {
		return Observation{Unhealthy, "MONITOR_UNHEALTHY"}
	}
	return Observation{Healthy, "CURRENT_PRODUCTION_BACKUP"}
}
