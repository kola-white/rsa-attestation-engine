package evidencecredential_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/credential"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/credential/sdjwtvc"
	ec "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evidencecredential"
)

type lifecycleSigner struct {
	key *rsa.PrivateKey
	kid string
}

func (s lifecycleSigner) KeyID() string             { return s.kid }
func (s lifecycleSigner) PublicKey() *rsa.PublicKey { return &s.key.PublicKey }
func (s lifecycleSigner) SignEvidenceClaims(_ context.Context, c ec.Claims) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
	token.Header["kid"] = s.kid
	token.Header["typ"] = "dc+sd-jwt"
	raw, err := token.SignedString(s.key)
	return raw + "~", err
}

type lifecycleRegistry map[string]*rsa.PublicKey

func (r lifecycleRegistry) ResolveIssuerKey(_ context.Context, issuer, kid, alg string) (any, string, error) {
	if issuer != ec.Issuer || alg != "RS256" || r[kid] == nil {
		return nil, "", errors.New("unregistered synthetic fixture key")
	}
	return r[kid], "explicit synthetic registration", nil
}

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
	f := ec.Facts{Claims: original, Key: p.Key, TokenDigest: ec.Digest([]byte(artifact)), Snapshot: p.Snapshot, Manifest: p.Manifest, KnownStatus: true, BindingValid: true, OriginalAdjudicatedAt: now.Add(-2 * time.Minute)}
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
	if token == artifact || child.ID == original.ID || child.Lifecycle == nil || child.Lifecycle.RootID != original.ID || child.Lifecycle.ParentID != original.ID || child.Lifecycle.ParentSHA256 != f.TokenDigest || child.Lifecycle.OriginalAdjudicatedAt != f.OriginalAdjudicatedAt.Unix() || !child.ExpiresAt.After(original.ExpiresAt.Time) {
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
	if err != nil || successor.Lifecycle == nil || successor.Lifecycle.ParentID != child.ID || successor.Lifecycle.RootID != original.ID || successor.Lifecycle.OriginalAdjudicatedAt != f.OriginalAdjudicatedAt.Unix() {
		t.Fatal("supersession lost original attestation", err)
	}
	t.Run("rotated-current-key-retains-original-expired-artifact-integrity", func(t *testing.T) {
		rotatedKey, err := rsa.GenerateKey(rand.Reader, 3072)
		if err != nil {
			t.Fatal(err)
		}
		rotated := lifecycleSigner{key: rotatedKey, kid: "rotated-synthetic-fixture"}
		p2 := prepared
		p2.Now = now.Add(121 * time.Minute)
		p2.ExpiresAt = p2.Now.Add(30 * time.Minute)
		p2.Authority.RecordedThrough = p2.Now
		p2.Key = ec.KeyBinding{Issuer: ec.Issuer, KID: rotated.KeyID(), Fingerprint: ec.Fingerprint(rotated.PublicKey()), PublicKey: rotated.PublicKey(), ValidFrom: p2.Now.Add(-time.Minute), ValidUntil: p2.Now.Add(time.Hour)}
		rotatedClaims, rotatedToken, err := ec.RenewLocked(ctx, p2, f, "RENEW", rotated)
		if err != nil || rotatedClaims.CredentialFingerprint == original.CredentialFingerprint || rotatedClaims.Lifecycle.OriginalAdjudicatedAt != f.OriginalAdjudicatedAt.Unix() {
			t.Fatal("rotation failed", err)
		}
		keys := lifecycleRegistry{s.KeyID(): s.PublicKey(), rotated.KeyID(): rotated.PublicKey()}
		profile := sdjwtvc.New(keys, sdjwtvc.WithExpectedVCT(ec.VCT))
		old, err := profile.VerifyAndNormalize(ctx, []byte(artifact), credential.VerificationOptions{Now: p2.Now})
		if err != nil || old.Cryptographic.Signature != credential.EvidenceValid || old.Validity.Result != credential.EvidenceInvalid {
			t.Fatal("expired historical signature conflated with current validity", err)
		}
		current, err := profile.VerifyAndNormalize(ctx, []byte(rotatedToken), credential.VerificationOptions{Now: p2.Now})
		if err != nil || current.Cryptographic.Signature != credential.EvidenceValid || current.Validity.Result != credential.EvidenceValid {
			t.Fatal("new-key profile verification failed", err)
		}
	})
	for _, name := range []string{"missing-adjudication-time", "future-adjudication-time", "revoked", "unknown-status", "disqualified", "invalid-parent-key", "revoked-parent-key", "changed-claim", "changed-snapshot", "changed-manifest", "changed-subject", "changed-holder", "missing-holder", "reused-index", "changed-list", "missing-status", "unavailable-authority", "revoked-authority", "invalid-current-key", "backdated-renewal", "reinstatement"} {
		t.Run(name, func(t *testing.T) {
			bad, parent, action := prepared, f, "RENEW"
			switch name {
			case "missing-adjudication-time":
				parent.OriginalAdjudicatedAt = time.Time{}
			case "future-adjudication-time":
				parent.OriginalAdjudicatedAt = now.Add(time.Minute)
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
