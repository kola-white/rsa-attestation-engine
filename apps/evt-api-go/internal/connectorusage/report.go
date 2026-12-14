package connectorusage

import (
	"bytes"
	"encoding/json"
	cs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorstate"
	"io"
	"sort"
	"time"
)

type Totals struct {
	Day                   string            `json:"day"`
	Class                 string            `json:"class"`
	Integrations          int               `json:"integrations"`
	ReturningIntegrations int               `json:"returningIntegrations"`
	Events                map[string]uint64 `json:"events"`
}
type Summary struct {
	Contract    string   `json:"contract"`
	CapturedUTC string   `json:"capturedUTC"`
	Retention   string   `json:"retention"`
	Days        []Totals `json:"days"`
}

func parseDaily(r cs.Record) (Daily, error) {
	var v Daily
	d := json.NewDecoder(bytes.NewReader(r.Value))
	d.DisallowUnknownFields()
	if r.Kind != "usage" || d.Decode(&v) != nil || d.Decode(new(any)) != io.EOF || v.Contract != "cvera.mcp03.usage.v1" || !opaque.MatchString(v.Integration) || v.Events == nil || len(v.Events) > 5 {
		return Daily{}, ErrUsage
	}
	if _, e := time.Parse("2006-01-02", v.Day); e != nil {
		return Daily{}, ErrUsage
	}
	switch v.Class {
	case "SYNTHETIC", "UNCLASSIFIED":
		if v.EvidenceRef != "" {
			return Daily{}, ErrUsage
		}
	case "INTERNAL", "EXTERNAL_REVIEWED":
		if !evidence.MatchString(v.EvidenceRef) {
			return Daily{}, ErrUsage
		}
	default:
		return Daily{}, ErrUsage
	}
	for event, n := range v.Events {
		switch event {
		case "REQUEST_CREATED", "PRESENTATION_SUBMITTED", "PRESENTATION_DENIED", "VERIFICATION_ACCEPTED", "VERIFICATION_DENIED":
		default:
			return Daily{}, ErrUsage
		}
		if n > 1<<53 {
			return Daily{}, ErrUsage
		}
	}
	return v, nil
}

// Summarize discards pseudonyms and evidence references from exported output.
// External classification requires an operator-owned evidence mapping; neither
// a genuine-policy path nor a successful automated check establishes adoption.
func Summarize(records []cs.Record) (Summary, error) {
	buckets := map[string]*Totals{}
	integrations := map[string]map[string]bool{}
	seenDays := map[string]map[string]bool{}
	var values []Daily
	for _, r := range records {
		v, e := parseDaily(r)
		if e != nil {
			return Summary{}, e
		}
		key := v.Class + "/" + v.Integration
		if seenDays[key] == nil {
			seenDays[key] = map[string]bool{}
		}
		seenDays[key][v.Day] = true
		values = append(values, v)
	}
	for _, v := range values {
		key := v.Day + "/" + v.Class
		if buckets[key] == nil {
			buckets[key] = &Totals{Day: v.Day, Class: v.Class, Events: map[string]uint64{}}
			integrations[key] = map[string]bool{}
		}
		integrations[key][v.Integration] = true
		for event, n := range v.Events {
			switch event {
			case "REQUEST_CREATED", "PRESENTATION_SUBMITTED", "PRESENTATION_DENIED", "VERIFICATION_ACCEPTED", "VERIFICATION_DENIED":
			default:
				return Summary{}, ErrUsage
			}
			if n > 1<<53 || buckets[key].Events[event] > (1<<53)-n {
				return Summary{}, ErrUsage
			}
			buckets[key].Events[event] += n
		}
	}
	out := Summary{Contract: "cvera.mcp03.usage-summary.v1", CapturedUTC: time.Now().UTC().Format(time.RFC3339), Retention: "Current UTC day and seven completed UTC days; expiry cleanup applies. Returning means observed on at least two retained days, not proven ongoing dependency.", Days: []Totals{}}
	keys := []string{}
	for key := range buckets {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		v := buckets[key]
		v.Integrations = len(integrations[key])
		for id := range integrations[key] {
			if len(seenDays[v.Class+"/"+id]) >= 2 {
				v.ReturningIntegrations++
			}
		}
		out.Days = append(out.Days, *v)
	}
	return out, nil
}
