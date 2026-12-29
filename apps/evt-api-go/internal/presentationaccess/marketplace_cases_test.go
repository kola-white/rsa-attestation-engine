package presentationaccess

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
)

// These are isolated sample workflows, not OpenAI prompt execution or genuine
// holder approval. Reuse the existing native SQL/trust fixture without adding a
// production synthetic mode, issuer exception or new holder mechanism.
func TestMarketplaceWaitingStatusCannotInventConsentOrEmploymentDecision(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	if _, err := f.s.Create(ctx, f.tenant, "marketplace_wrong_purpose", "MAKE_HIRING_DECISION"); !errors.Is(err, ErrUnavailable) {
		t.Fatal("employment decision purpose accepted")
	}
	created, err := f.s.Create(ctx, f.tenant, "marketplace_waiting_status", Purpose)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		status, err := f.s.Status(ctx, f.tenant, created.TransactionRef)
		if err != nil || status.Status != "WAITING_FOR_HOLDER" || status.PresentationRef != "" || status.TransactionRef != created.TransactionRef {
			t.Fatal("status invented a holder action or presentation")
		}
		raw, err := json.Marshal(status)
		if err != nil || bytes.Contains(raw, []byte(f.subject)) || bytes.Contains(raw, []byte(f.credential)) || bytes.Contains(raw, []byte("Engineer")) {
			t.Fatal("waiting status disclosed private credential data")
		}
	}
	if _, err := f.s.Verify(ctx, f.tenant, created.TransactionRef, ""); err == nil {
		t.Fatal("waiting request verified without holder submission")
	}
	status, err := f.s.Status(ctx, f.tenant, created.TransactionRef)
	if err != nil || status.Status != "WAITING_FOR_HOLDER" || status.PresentationRef != "" {
		t.Fatal("denied verification changed waiting state")
	}
}
