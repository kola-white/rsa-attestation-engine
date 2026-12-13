package evidencecredential_test

import (
	"context"
	"testing"
	"time"

	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/authority"
	ec "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evidencecredential"
)

func TestSelectedAuthorityDoesNotFallBackToHistoricalGrant(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	old := snapshot(t, now, false)
	selected := snapshot(t, now, true) // Current explicitly revoked mandate.
	all := old
	all.Entries = append(all.Entries, selected.Entries...)
	all.RecordingPosition = old.RecordingPosition + selected.RecordingPosition
	id := selected.Entries[0].Record.AuthorizationID
	view, err := authority.SelectAuthorization(all, id)
	if err != nil {
		t.Fatal(err)
	}
	if view.RecordingPosition != all.RecordingPosition || !view.RecordedThrough.Equal(all.RecordedThrough) {
		t.Fatal("source recording boundary changed")
	}
	result, err := ec.AuthorityAt(context.Background(), view, "employer", now)
	if err != nil || result.Decision != authority.AuthorityUnauthorized {
		t.Fatal("selected revoked authority fell back to historical authority", result, err)
	}
	for _, id := range []string{"", "missing"} {
		if _, err := authority.SelectAuthorization(all, id); err == nil {
			t.Fatal("missing selection accepted")
		}
	}
	bad := all
	bad.Complete = false
	if _, err := authority.SelectAuthorization(bad, id); err == nil {
		t.Fatal("incomplete source accepted")
	}
	bad = all
	bad.Entries = append([]authority.AuthoritySnapshotEntry(nil), all.Entries...)
	bad.Entries[0].Record.IssuerID = ""
	if _, err := authority.SelectAuthorization(bad, id); err == nil {
		t.Fatal("invalid unselected history hidden")
	}
	active, err := authority.SelectAuthorization(all, old.Entries[0].Record.AuthorizationID)
	if err != nil {
		t.Fatal(err)
	}
	result, err = ec.AuthorityAt(context.Background(), active, "employer", now)
	if err != nil || result.Decision != authority.AuthorityAuthorized {
		t.Fatal("valid selected mandate not usable", result, err)
	}
}
