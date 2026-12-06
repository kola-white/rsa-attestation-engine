package portablepublication_test

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	a "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/authority"
	ec "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evidencecredential"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evt"
	pub "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portablepublication"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
	b "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portableverify"
)

// All authority, claims and keys below are synthetic test material. Exercising a
// genuine-policy adapter is not evidence of genuine organizational authority.
func publicationFixture(t *testing.T) (pub.Config, pub.Snapshot, *evt.AttestationSigner, string, b.Input) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "synthetic-publication.pem")
	if err = os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0600); err != nil {
		t.Fatal(err)
	}
	signer, err := evt.NewAttestationSignerFromPEMPath(file)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("../../../../interoperability/stage4b/fixtures/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Name  string  `json:"name"`
		Input b.Input `json:"input"`
	}
	if err = json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	var source b.Input
	for _, v := range vectors {
		if v.Name == "fresh" {
			source = v.Input
		}
	}
	now := time.Unix(source.Policy.Now, 0).UTC()
	body, err := base64.RawURLEncoding.DecodeString(strings.Split(source.Credential, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims jwt.MapClaims
	if err = json.Unmarshal(body, &claims); err != nil {
		t.Fatal(err)
	}
	cfg := pub.Config{AuthorizationID: "private-synthetic-authorization", Employer: claims["employment"].(map[string]any)["employer_id"].(string), TrustURI: "https://trust.example.invalid/manifest", StatusURI: "https://status.example.invalid/list"}
	start := now.Add(-3 * time.Hour)
	decision := &a.AuthorizationAdjudication{DecisionID: "private-synthetic-decision", AuthorizationID: cfg.AuthorizationID, IssuerID: ec.Issuer, AuthoritySubjectID: cfg.Employer, ClaimType: "employment.role", Outcome: a.AdjudicationApproved, DecisionMakerID: "private-reviewer", AuthorityBasis: "private-documentary-basis", EvidenceRef: "private-document-reference", DecidedAt: start.Add(time.Hour), RecordedAt: start.Add(time.Hour)}
	entry := a.AuthoritySnapshotEntry{Record: a.AuthorizationRecord{AuthorizationID: cfg.AuthorizationID, IssuerID: ec.Issuer, AuthoritySubjectID: cfg.Employer, ClaimType: "employment.role", Adjudication: decision}}
	for i, event := range []a.AuthorizationEvent{a.EventSubmit, a.EventApprove, a.EventActivate} {
		at := start.Add(time.Duration(i) * time.Hour)
		if err = entry.Journal.Append(a.AuthorizationJournalEvent{EventID: string(event), AuthorizationID: cfg.AuthorizationID, EventType: event, EffectiveAt: at, RecordedAt: at, ActorID: decision.DecisionMakerID, EvidenceRef: decision.EvidenceRef, ConditionsSatisfied: true}); err != nil {
			t.Fatal(err)
		}
	}
	root := ec.KeyBinding{Issuer: ec.Issuer, KID: signer.KeyID(), Fingerprint: ec.Fingerprint(signer.PublicKey()), PublicKey: signer.PublicKey(), ValidFrom: now.Add(-2 * time.Hour), ValidUntil: now.Add(24 * time.Hour)}
	s := pub.Snapshot{ObservedAt: now, Version: 1, Authority: a.AuthoritySnapshot{Complete: true, RecordingPosition: 5, RecordedThrough: now, Entries: []a.AuthoritySnapshotEntry{entry}}, Root: root, Keys: []ec.KeyBinding{root}, Slots: []pub.StatusSlot{{Index: 37}}}
	claims["iat"], claims["nbf"], claims["exp"] = now.Unix()-60, now.Unix()-60, now.Unix()+7200
	claims["credential_spki_sha256"] = root.Fingerprint
	claims["status"] = map[string]any{"status_list": map[string]any{"idx": 37, "uri": cfg.StatusURI}}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["typ"], token.Header["kid"] = "dc+sd-jwt", root.KID
	raw, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, s, signer, raw + "~", source
}

func TestPublicationProjectionAndIndependentConsumption(t *testing.T) {
	cfg, s, signer, credential, original := publicationFixture(t)
	build := func(snapshot pub.Snapshot) (pub.Claims, pt.Input) {
		t.Helper()
		claims, err := pub.Build(context.Background(), cfg, snapshot)
		if err != nil {
			t.Fatal(err)
		}
		tr, err := signer.SignPortableTrust(context.Background(), claims.Trust)
		if err != nil {
			t.Fatal(err)
		}
		st, err := signer.SignPortableStatus(context.Background(), claims.Status)
		if err != nil {
			t.Fatal(err)
		}
		from, until := snapshot.Root.ValidFrom.Unix(), snapshot.Root.ValidUntil.Unix()
		input := pt.Input{Credential: credential, Anchor: pt.Anchor{Issuer: ec.Issuer, KID: signer.KeyID(), Key: claims.Trust.Status.JWK, ValidFrom: &from, ValidUntil: &until}, Policy: pt.Policy{Now: snapshot.ObservedAt.Unix(), ExpectedSubject: original.Policy.ExpectedSubject, Issuer: ec.Issuer, TrustURI: cfg.TrustURI, AuthorityMode: "CURRENT"}, Trust: &pt.Artifact{Availability: "AVAILABLE", JWS: tr}, Status: &pt.Artifact{Availability: "AVAILABLE", JWS: st}}
		return claims, input
	}
	claims, input := build(s)
	result, err := pt.Verify(input, pt.NewState())
	if err != nil || !result.Credential.Eligible || result.Credential.Status != "GOOD" {
		t.Fatal("independent public evaluation", err, result)
	}
	metadata, err := pt.InspectPublication(input.Trust.JWS, input.Status.JWS, input.Anchor, input.Policy, false)
	if err != nil || metadata.TrustVersion != 1 || metadata.StatusVersion != 1 {
		t.Fatal("publication inspection failed", err, metadata)
	}
	stalePolicy := input.Policy
	stalePolicy.Now += 901
	if _, err = pt.InspectPublication(input.Trust.JWS, input.Status.JWS, input.Anchor, stalePolicy, false); err == nil {
		t.Fatal("stale publication accepted as current")
	}
	if _, err = pt.InspectPublication(input.Trust.JWS, input.Status.JWS, input.Anchor, stalePolicy, true); err != nil {
		t.Fatal("authenticated historical publication unavailable for rollback comparison", err)
	}
	floorPolicy := input.Policy
	floorPolicy.MinStatusVersion = 2
	if _, err = pt.InspectPublication(input.Trust.JWS, input.Status.JWS, input.Anchor, floorPolicy, false); err == nil {
		t.Fatal("publisher ignored trusted retained floor")
	}
	if _, err = pt.InspectPublication(input.Status.JWS, input.Trust.JWS, input.Anchor, input.Policy, false); err == nil {
		t.Fatal("publication token substitution accepted")
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = signer.SignPortableTrust(cancelled, claims.Trust); err == nil {
		t.Fatal("cancelled signing operation continued")
	}
	syntheticClaims := claims.Trust
	syntheticClaims.Synthetic = true
	if _, err = signer.SignPortableTrust(context.Background(), syntheticClaims); err == nil {
		t.Fatal("genuine-purpose signer accepted synthetic publication")
	}
	encoded, _ := json.Marshal(claims)
	for _, private := range []string{cfg.AuthorizationID, "private-reviewer", "private-document", "private-synthetic-decision"} {
		if bytes.Contains(encoded, []byte(private)) {
			t.Fatal("private authority provenance published")
		}
	}
	compressed, err := base64.RawURLEncoding.DecodeString(claims.Status.List.Lst)
	if err != nil {
		t.Fatal(err)
	}
	z, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	bits, err := io.ReadAll(io.LimitReader(z, pub.CohortBytes+1))
	_ = z.Close()
	if err != nil || len(bits) != pub.CohortBytes || bits[4]&(1<<5) != 0 {
		t.Fatal("status index or minimum privacy cohort changed")
	}
	boundary := input
	boundary.Policy.Now += 900
	if r, e := pt.Verify(boundary, pt.NewState()); e != nil || r.Material != "VALID" || r.Credential.Status != "GOOD" {
		t.Fatal("inclusive freshness boundary", e, r)
	}
	s.Version = 2
	s.Slots[0].Revoked = true
	_, revoked := build(s)
	if r, e := pt.Verify(revoked, pt.NewState()); e != nil || r.Credential.Crypto != "VALID" || r.Credential.Status != "REVOKED" || r.Credential.Eligible {
		t.Fatal("revocation changed cryptographic meaning", e, r)
	}
	at := s.ObservedAt.Add(-10 * time.Second)
	if err = s.Authority.Entries[0].Journal.Append(a.AuthorizationJournalEvent{EventID: "suspension", AuthorizationID: cfg.AuthorizationID, EventType: a.EventSuspend, EffectiveAt: at, RecordedAt: at, ActorID: "private-reviewer", EvidenceRef: "private-document-reference", ConditionsSatisfied: true}); err != nil {
		t.Fatal(err)
	}
	s.Version = 3
	s.Slots[0].Revoked = false
	_, suspended := build(s)
	r, err := pt.Verify(suspended, pt.NewState())
	if err != nil || r.CurrentAuthority != "UNAUTHORIZED" || r.IssuanceAuthority != "AUTHORIZED" || r.Credential.Eligible {
		t.Fatal("current and historical authority conflated", err, r)
	}
	suspended.Policy.AuthorityMode = "ISSUANCE_TIME"
	if r, e := pt.Verify(suspended, pt.NewState()); e != nil || !r.Credential.Eligible {
		t.Fatal("explicit issuance-time authority policy lost", e, r)
	}
	swapped := input
	swapped.Trust = input.Status
	if r, _ := pt.Verify(swapped, pt.NewState()); r.Credential.Eligible {
		t.Fatal("cross-token substitution accepted")
	}
	// Optional public-only export for the isolated independent JavaScript
	// exercise. Private fixture keys/journal records never enter this file.
	if output := os.Getenv("CVERA_PUBLICATION_TEST_OUTPUT"); output != "" {
		current := suspended
		current.Policy.AuthorityMode = "CURRENT"
		vectors := []map[string]any{
			{"name": "go-projection-good", "inputs": []pt.Input{input}, "expected": []map[string]any{{"credential.credentialStatus": "GOOD"}}},
			{"name": "go-projection-inclusive-freshness", "inputs": []pt.Input{boundary}, "expected": []map[string]any{{"trustMaterial": "VALID", "credential.credentialStatus": "GOOD"}}},
			{"name": "go-projection-revocation", "inputs": []pt.Input{revoked}, "expected": []map[string]any{{"credential.credentialStatus": "REVOKED", "credential.cryptographicIntegrity": "VALID"}}},
			{"name": "go-projection-current-authority", "inputs": []pt.Input{current}, "expected": []map[string]any{{"currentAuthority": "UNAUTHORIZED", "issuanceAuthority": "AUTHORIZED", "credential.eligibleWithoutHolder": false}}},
			{"name": "go-projection-historical-authority", "inputs": []pt.Input{suspended}, "expected": []map[string]any{{"credential.eligibleWithoutHolder": true}}},
		}
		file, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		err = json.NewEncoder(file).Encode(map[string]any{"syntheticTestMaterial": true, "genuineAuthorityDemonstrated": false, "cases": vectors})
		closeErr := file.Close()
		if err != nil || closeErr != nil {
			t.Fatal("public projection export failed", err, closeErr)
		}
	}
}

func TestPublicationProjectionRejectsInsufficientSource(t *testing.T) {
	for _, name := range []string{"no-scope", "wrong-employer", "incomplete", "no-adjudication", "near-root-expiry", "revoked-root", "duplicate-index", "out-of-range", "duplicate-key", "missing-root-key"} {
		t.Run(name, func(t *testing.T) {
			cfg, s, _, _, _ := publicationFixture(t)
			switch name {
			case "no-scope":
				cfg.AuthorizationID = ""
			case "wrong-employer":
				cfg.Employer = "unrelated-employer"
			case "incomplete":
				s.Authority.Complete = false
			case "no-adjudication":
				s.Authority.Entries[0].Record.Adjudication = nil
			case "near-root-expiry":
				s.Root.ValidUntil = s.ObservedAt.Add(900 * time.Second)
			case "revoked-root":
				s.Root.Revoked = true
			case "duplicate-index":
				s.Slots = append(s.Slots, s.Slots[0])
			case "out-of-range":
				s.Slots[0].Index = pub.CohortBytes * 8
			case "duplicate-key":
				s.Keys = append(s.Keys, s.Keys[0])
			case "missing-root-key":
				s.Keys[0].KID = "different-key-id"
			}
			if _, err := pub.Build(context.Background(), cfg, s); err == nil {
				t.Fatal("insufficient source accepted")
			}
		})
	}
}
