package connectorstate

import (
	"bytes"
	"context"
	"testing"

	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectortest"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
)

func TestExplicitOwnerInstallationStaysDisabledAndCannotReset(t *testing.T) {
	f := connectortest.Postgres(t)
	ctx := context.Background()
	key := bytes.Repeat([]byte{7}, 32)
	runtime, e := NewSQL(f.Runtime, key, f.Epoch)
	if e != nil {
		t.Fatal(e)
	}
	owner, e := NewSQL(f.Admin, key, f.Epoch)
	if e != nil {
		t.Fatal(e)
	}
	// This is a disposable initial-install fixture, not a restored production
	// namespace or a human/genuine acceptance record.
	if _, e = f.Admin.Exec(`UPDATE public.connector_control SET enabled=false,installed=false,install_ref=''`); e != nil {
		t.Fatal(e)
	}
	profile := "abcdefghijklmnopqrstuvwxyz_1234567890123456" // 43 opaque characters
	if len(profile) != 43 {
		t.Fatal("test profile key length")
	}
	snapshot, _ := pt.NewState().Snapshot()
	if _, e = runtime.InstallInitial(ctx, profile, snapshot); e == nil {
		t.Fatal("runtime acquired owner installation authority")
	}
	if _, e = owner.ReconcileInitial(ctx, profile, snapshot); e == nil {
		t.Fatal("reconcile installed missing state")
	}
	if result, e := owner.InstallInitial(ctx, profile, snapshot); e != nil || result != "INSTALLED_DISABLED" {
		t.Fatal("explicit initial install", result, e)
	}
	var enabled, installed, genuine bool
	var count int
	if f.Admin.QueryRow(`SELECT enabled,installed,genuine_ready FROM public.connector_control WHERE singleton`).Scan(&enabled, &installed, &genuine) != nil || enabled || !installed || genuine {
		t.Fatal("installation activated service")
	}
	if f.Admin.QueryRow(`SELECT count(*) FROM public.connector_records`).Scan(&count) != nil || count != 1 {
		t.Fatal("unexpected initial namespace records")
	}
	if runtime.Ready(ctx, "SYNTHETIC") || runtime.Ready(ctx, "GENUINE") {
		t.Fatal("installation enabled runtime")
	}
	if result, e := owner.ReconcileInitial(ctx, profile, snapshot); e != nil || result != "RECONCILED_DISABLED" {
		t.Fatal("uncertain commit reconciliation", result, e)
	}
	if f.Admin.QueryRow(`SELECT enabled FROM public.connector_control`).Scan(&enabled) != nil || enabled {
		t.Fatal("reconciliation leaked temporary activation")
	}
	if _, e = f.Admin.Exec(`DELETE FROM public.connector_records WHERE kind='trust'`); e != nil {
		t.Fatal(e)
	}
	if _, e = owner.InstallInitial(ctx, profile, snapshot); e == nil {
		t.Fatal("missing history silently reinitialized")
	}
	var marker string
	if f.Admin.QueryRow(`SELECT value FROM public.protected_synthetic_marker`).Scan(&marker) != nil || marker != "synthetic-not-human-adjudication" {
		t.Fatal("protected record changed")
	}
}
