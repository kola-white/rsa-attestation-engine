package evidencecredential_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/credential"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/credential/sdjwtvc"
	ec "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evidencecredential"
)

func TestRenewalPreservesOriginalAttestation(t *testing.T) {
	ctx := context.Background()
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	holder, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	s := signer{key}
	now := time.Now().UTC().Truncate(time.Second)
	p := ec.Prepared{Context: ec.Commitment{RequestID: uuid.NewString(), BindingID: uuid.NewString(), CaseID: "synthetic-case", EmployerID: "employer", SubjectID: uuid.NewString(), RequestVersion: 1, SnapshotDigest: ec.Digest([]byte("synthetic snapshot")), ManifestID: uuid.NewString(), ManualPolicy: ec.ManualPolicy},
		Employment: credential.EmploymentRelationship{EmployerID: "employer", Title: "Synthetic role"}, Snapshot: "synthetic snapshot", Authority: snapshot(t, now, false),
		Key: ec.KeyBinding{Issuer: ec.Issuer, KID: s.KeyID(), Fingerprint: ec.Fingerprint(s.PublicKey()), PublicKey: s.PublicKey(), ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(2 * time.Hour)},
		Now: now, ExpiresAt: now.Add(30 * time.Minute), HolderPublicKey: &holder.PublicKey,
		Status: &ec.CredentialStatus{List: ec.StatusListReference{Index: 37, URI: "https://status.synthetic.invalid/list"}}}
	manifest, _ := json.Marshal(map[string]any{"bindingId": p.Context.BindingID, "requestId": p.Context.RequestID, "caseId": p.Context.CaseID, "subjectId": p.Context.SubjectID, "employerId": p.Context.EmployerID, "issuerId": ec.Issuer, "claimType": credential.ClaimTypeEmploymentRole, "claimDigest": p.Context.SnapshotDigest, "policy": ec.ManualPolicy, "requiredChecks": []string{"role"}, "evidence": []map[string]string{{"uploadId": uuid.NewString(), "checkId": "role", "evidenceHash": ec.Digest([]byte("synthetic evidence")), "reviewId": uuid.NewString(), "reviewerId": uuid.NewString(), "reviewGrantId": uuid.NewString(), "scanStatus": "PENDING"}}})
	p.Manifest, p.Context.ManifestDigest = string(manifest), ec.Digest(manifest)
	original, artifact, err := ec.IssueLocked(ctx, p, s)
	if err != nil {
		t.Fatal(err)
	}
	f := ec.Facts{Claims: original, Key: p.Key, TokenDigest: ec.Digest([]byte(artifact)), Snapshot: p.Snapshot, Manifest: p.Manifest, KnownStatus: true, BindingValid: true}
	before, _ := json.Marshal(f)
	prepared := p
	prepared.Now = now.Add(31 * time.Minute) // Renewal is permitted after credential expiry, not revocation.
	prepared.ExpiresAt = now.Add(61 * time.Minute)
	prepared.Authority.RecordedThrough = prepared.Now
	prepared.Status = &ec.CredentialStatus{List: ec.StatusListReference{Index: 38, URI: p.Status.List.URI}}
	child, token, err := ec.RenewLocked(ctx, prepared, f, "RENEW", s)
	if err != nil {
		t.Fatal(err)
	}
	if token == artifact || child.ID == original.ID || child.Lifecycle == nil || child.Lifecycle.RootID != original.ID || child.Lifecycle.ParentID != original.ID || child.Lifecycle.ParentSHA256 != f.TokenDigest || child.Lifecycle.AttestationAsOf != original.IssuedAt.Unix() || !child.ExpiresAt.After(original.ExpiresAt.Time) {
		t.Fatal("renewal failed to preserve immutable lineage/as-of time")
	}
	after, _ := json.Marshal(f)
	if string(before) != string(after) {
		t.Fatal("parent facts mutated")
	}
	adapter := sdjwtvc.New(registeredFixtureKey{key: &key.PublicKey}, sdjwtvc.WithExpectedVCT(ec.VCT))
	normalized, err := adapter.VerifyAndNormalize(ctx, []byte(token), credential.VerificationOptions{Now: prepared.Now})
	if err != nil || normalized.Cryptographic.Signature != credential.EvidenceValid {
		t.Fatal("existing profile compatibility", err)
	}
	childFacts := f
	childFacts.Claims, childFacts.TokenDigest = child, ec.Digest([]byte(token))
	next := prepared
	next.Now = now.Add(32 * time.Minute)
	next.Authority.RecordedThrough = next.Now
	next.Status = &ec.CredentialStatus{List: ec.StatusListReference{Index: 39, URI: p.Status.List.URI}}
	successor, _, err := ec.RenewLocked(ctx, next, childFacts, "SUPERSEDE", s)
	if err != nil || successor.Lifecycle == nil || successor.Lifecycle.ParentID != child.ID || successor.Lifecycle.RootID != original.ID || successor.Lifecycle.AttestationAsOf != original.IssuedAt.Unix() {
		t.Fatal("supersession lost original attestation", err)
	}
	for _, name := range []string{"revoked", "unknown-status", "disqualified", "invalid-parent-key", "revoked-parent-key", "changed-claim", "changed-snapshot", "changed-manifest", "changed-subject", "changed-holder", "missing-holder", "reused-index", "changed-list", "missing-status", "unavailable-authority", "revoked-authority", "invalid-current-key", "backdated-renewal", "reinstatement"} {
		t.Run(name, func(t *testing.T) {
			bad, parent, action := prepared, f, "RENEW"
			switch name {
			case "revoked":
				parent.ClaimRevoked = true
			case "unknown-status":
				parent.KnownStatus = false
			case "disqualified":
				parent.BindingValid = false
			case "invalid-parent-key":
				parent.Key.Fingerprint = ec.Digest([]byte("other"))
			case "revoked-parent-key":
				parent.Key.Revoked = true
			case "changed-claim":
				bad.Employment.Title = "New assertion requiring new adjudication"
			case "changed-snapshot":
				bad.Snapshot = "changed"
			case "changed-manifest":
				bad.Manifest = "changed"
			case "changed-subject":
				bad.Context.SubjectID = uuid.NewString()
			case "changed-holder":
				bad.HolderPublicKey = &key.PublicKey
			case "missing-holder":
				bad.HolderPublicKey = nil
			case "reused-index":
				bad.Status = p.Status
			case "changed-list":
				bad.Status = &ec.CredentialStatus{List: ec.StatusListReference{Index: 38, URI: "https://other.synthetic.invalid/list"}}
			case "missing-status":
				bad.Status = nil
			case "unavailable-authority":
				bad.Authority.Complete = false
			case "revoked-authority":
				bad.Authority = snapshot(t, bad.Now, true)
			case "invalid-current-key":
				bad.Key.Revoked = true
			case "backdated-renewal":
				bad.Now = now.Add(-time.Second)
			case "reinstatement":
				action = "REINSTATE"
			}
			_, raw, err := ec.RenewLocked(ctx, bad, parent, action, s)
			if err == nil || raw != "" {
				t.Fatal("unsafe renewal signed")
			}
		})
	}
}
