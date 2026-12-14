package connectorusage

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	cs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorstate"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectortest"
)

func TestEncryptedUsageIsTransactionalPseudonymousAndDoesNotInferExternalAdoption(t *testing.T) {
	f := connectortest.Postgres(t)
	ctx := context.Background()
	key := bytes.Repeat([]byte{5}, 32)
	state, _ := cs.NewSQL(f.Runtime, key, f.Epoch)
	owner, _ := cs.NewSQL(f.Admin, key, f.Epoch)
	tenant := strings.Repeat("a", 43)
	recorder, e := New(state, bytes.Repeat([]byte{4}, 32), "synthetic-generation-only", "GENUINE", nil)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	tx, e := state.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if e = recorder.Record(tx, "VERIFICATION_ACCEPTED", tenant, now); e != nil {
		t.Fatal(e)
	}
	state.Rollback(tx)
	rows, e := owner.OwnerUsage(ctx)
	if e != nil || len(rows) != 0 {
		t.Fatal("rolled-back attempt counted", e)
	}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tx, e := state.Begin(ctx)
			if e != nil {
				t.Error(e)
				return
			}
			defer state.Rollback(tx)
			if recorder.Record(tx, "VERIFICATION_DENIED", tenant, now) != nil || state.Commit(tx) != nil {
				t.Error("lost concurrent usage")
			}
		}()
	}
	wg.Wait()
	rows, e = owner.OwnerUsage(ctx)
	if e != nil || len(rows) != 1 {
		t.Fatal("counter rows", len(rows), e)
	}
	if rows[0].Subject != "" || rows[0].RequestID != "" || bytes.Contains(rows[0].Value, []byte(tenant)) {
		t.Fatal("direct integration or personal data retained")
	}
	var daily Daily
	if json.Unmarshal(rows[0].Value, &daily) != nil || daily.Class != "UNCLASSIFIED" || daily.Events["VERIFICATION_DENIED"] != 6 {
		t.Fatal("wrong cohort/count", daily)
	}
	var plaintext bool
	if f.Admin.QueryRow(`SELECT position('VERIFICATION_DENIED'::bytea in payload)>0 FROM public.connector_records WHERE kind='usage'`).Scan(&plaintext) != nil || plaintext {
		t.Fatal("usage not encrypted")
	}
	if _, e = state.OwnerUsage(ctx); e == nil {
		t.Fatal("runtime exported owner usage")
	}
	summary, e := Summarize(rows)
	if e != nil || len(summary.Days) != 1 || summary.Days[0].Events["VERIFICATION_DENIED"] != 6 {
		t.Fatal("summary", e)
	}
	b, _ := json.Marshal(summary)
	if bytes.Contains(b, []byte(daily.Integration)) || bytes.Contains(b, []byte(tenant)) {
		t.Fatal("pseudonym exported")
	}
	if recorder.Record(ctx, "raw_credentials", tenant, now) == nil {
		t.Fatal("unsupported analytics field accepted")
	}
}

func TestSyntheticCohortCannotBePromotedAndExternalClassificationRequiresOwnerEvidence(t *testing.T) {
	f := connectortest.Postgres(t)
	state, _ := cs.NewSQL(f.Runtime, bytes.Repeat([]byte{5}, 32), f.Epoch)
	tenant := strings.Repeat("a", 43)
	if _, e := New(state, bytes.Repeat([]byte{4}, 32), "synthetic-generation-only", "GENUINE", map[string]Cohort{tenant: {Class: "EXTERNAL_REVIEWED"}}); e == nil {
		t.Fatal("external cohort without evidence")
	}
	r, e := New(state, bytes.Repeat([]byte{4}, 32), "synthetic-generation-only", "SYNTHETIC", map[string]Cohort{tenant: {Class: "EXTERNAL_REVIEWED", EvidenceRef: "sha256:" + strings.Repeat("1", 64)}})
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	tx, e := state.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer state.Rollback(tx)
	if r.Record(tx, "REQUEST_CREATED", tenant, time.Now()) != nil || state.Commit(tx) != nil {
		t.Fatal("synthetic count")
	}
	owner, _ := cs.NewSQL(f.Admin, bytes.Repeat([]byte{5}, 32), f.Epoch)
	rows, e := owner.OwnerUsage(ctx)
	if e != nil {
		t.Fatal(e)
	}
	s, e := Summarize(rows)
	if e != nil || s.Days[0].Class != "SYNTHETIC" {
		t.Fatal("synthetic activity promoted", e)
	}
}

func TestSummaryCountsReturningIntegrationsWithoutExportingTheirIdentifiers(t *testing.T) {
	var rows []cs.Record
	for _, day := range []string{"2026-12-12", "2026-12-13"} {
		b, _ := json.Marshal(Daily{Contract: "cvera.mcp03.usage.v1", Day: day, Class: "INTERNAL", EvidenceRef: "sha256:" + strings.Repeat("1", 64), Integration: strings.Repeat("x", 43), Events: map[string]uint64{"REQUEST_CREATED": 2, "VERIFICATION_ACCEPTED": 1}})
		rows = append(rows, cs.Record{Kind: "usage", Value: b})
	}
	s, e := Summarize(rows)
	if e != nil || len(s.Days) != 2 || s.Days[1].ReturningIntegrations != 1 {
		t.Fatal(s, e)
	}
	b, _ := json.Marshal(s)
	if bytes.Contains(b, []byte("sha256:"+strings.Repeat("1", 64))) || bytes.Contains(b, []byte(strings.Repeat("x", 43))) {
		t.Fatal("private linkage exported")
	}
}
