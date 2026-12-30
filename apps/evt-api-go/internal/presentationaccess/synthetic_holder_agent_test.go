package presentationaccess

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	hp "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/holderpresentation"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Exercises an actual unattended sample holder and native verification, not a
// fabricated workflow outcome. This remains loopback/offline engineering: the
// production genuine-only app never loads this agent or its sample authority.
func TestAutomatedSyntheticHolderUsesNativeEngineWithoutMac(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Fatal("Node required for synthetic holder functional test")
	}
	f := setup(t)
	ctx := context.Background()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(f.holder)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	approve := func(h Handoff, initialize, genuine bool) (Upload, bool) {
		t.Helper()
		packet := f.c.Trust
		packet.Credential = f.credential
		packet.Policy.ExpectedSubject = f.subject
		packet.Policy.Now = f.c.Now().Unix()
		packet.Trust, packet.Status = f.c.Material(ctx)
		if genuine {
			packet.Anchor.Synthetic = false
			packet.Policy.AllowSynthetic = false
		}
		input, err := json.Marshal(map[string]any{"packet": packet, "handoff": h, "directory": directory, "key": keyPEM, "initialize": initialize, "now": f.c.Now().Unix(), "tenant": f.tenant, "verifier": hp.Verifier{ID: "cvera-" + f.tenant, KID: f.c.KID, Key: f.s.publicPEM, ResponseURI: f.c.Origin + "/mcp03/holder/submit", Allow: true}})
		if err != nil {
			t.Fatal(err)
		}
		command := exec.Command("node", "--input-type=module", "-e", `
import fs from 'node:fs';
import {createPrivateKey} from 'node:crypto';
import {initializeSyntheticHolder, authorizeSyntheticSample} from '../../../../interoperability/mcp03/synthetic-holder-agent.mjs';
const x=JSON.parse(fs.readFileSync(0,'utf8'));
const c={mode:'SYNTHETIC_DEMONSTRATION_ONLY',packet:x.packet,directory:x.directory,key:createPrivateKey(x.key),
 tenant:x.tenant,recipient:'Synthetic recipient',aiClient:'Synthetic AI client',verifiers:[x.verifier]};
try {
 if(x.initialize)initializeSyntheticHolder(c);
 const r=await authorizeSyntheticSample(c,x.handoff,x.now);
 if(r.synthetic!==true||r.humanAuthorizationObtained!==false)throw Error('Invalid sample label');
 process.stdout.write(JSON.stringify(r.upload));
} catch { process.exitCode=1; }
`)
		command.Stdin = bytes.NewReader(input)
		output, err := command.Output()
		if err != nil {
			return Upload{}, false
		}
		var u Upload
		if json.Unmarshal(output, &u) != nil {
			t.Fatal("Invalid private sample output; raw bytes withheld")
		}
		return u, true
	}
	create := func(id string) (Created, Handoff) {
		t.Helper()
		c, err := f.s.Create(ctx, f.tenant, id, Purpose)
		if err != nil {
			t.Fatal(err)
		}
		h, err := f.s.Select(ctx, f.subject, c.TransactionRef, digest(f.credential))
		if err != nil {
			t.Fatal(err)
		}
		return c, h
	}
	c, h := create("synthetic_agent_first")
	// Genuine policy is rejected before setup, signing or state mutation.
	if _, ok := approve(h, true, true); ok {
		t.Fatal("Agent accepted genuine profile")
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 0 {
		t.Fatal("Denied genuine profile changed sample state")
	}
	u, ok := approve(h, true, false)
	if !ok {
		t.Fatal("Native synthetic holder failed; no actual holder approval demonstrated")
	}
	repeat, ok := approve(h, false, false)
	if !ok || repeat != u {
		t.Fatal("Agent did not reconcile the exact saved sample proof")
	}
	sub, err := f.s.Submit(ctx, h.TransferToken, u)
	if err != nil {
		t.Fatal("Go rejected native sample upload", err)
	}
	out, err := f.s.Verify(ctx, f.tenant, c.TransactionRef, sub.PresentationRef)
	if err != nil || out.Verification.Overall != "ACCEPTED_SYNTHETIC_PRESENTATION" || !out.Synthetic || out.Verification.Consent != "NOT_OBSERVABLE" {
		t.Fatal("Sample verification or human-authorization label invalid", err)
	}
	reconciled, err := f.s.Verify(ctx, f.tenant, c.TransactionRef, sub.PresentationRef)
	if err != nil || reconciled.Execution != "RECONCILED" || reconciled.EvaluatedAt != out.EvaluatedAt {
		t.Fatal("Native reconciliation changed acceptance")
	}
	c2, h2 := create("synthetic_agent_second")
	if _, err = f.s.Submit(ctx, h2.TransferToken, u); err == nil {
		t.Fatal("Sample proof crossed request nonce/context")
	}
	u2, ok := approve(h2, false, false)
	if !ok || u2.Presentation == u.Presentation {
		t.Fatal("Fresh request did not get a distinct holder proof")
	}
	sub2, err := f.s.Submit(ctx, h2.TransferToken, u2)
	if err != nil {
		t.Fatal(err)
	}
	out2, err := f.s.Verify(ctx, f.tenant, c2.TransactionRef, sub2.PresentationRef)
	if err != nil || out2.Verification.Overall != "ACCEPTED_SYNTHETIC_PRESENTATION" {
		t.Fatal("Second native sample verification failed", err)
	}
	if _, err = f.s.Status(ctx, f.otherTenant, c2.TransactionRef); err == nil {
		t.Fatal("Foreign recipient accessed sample")
	}
	bad := h2
	bad.Context.RecipientLabel = "Unpinned recipient"
	if _, ok := approve(bad, false, false); ok {
		t.Fatal("Agent authorized a changed recipient")
	}
	bad = h2
	bad.Context.Verifier.Key = "Unpinned key"
	if _, ok := approve(bad, false, false); ok {
		t.Fatal("Agent accepted a verifier key from the handoff")
	}
	bad = h2
	bad.Tenant = f.otherTenant
	if _, ok := approve(bad, false, false); ok {
		t.Fatal("Agent accepted another tenant")
	}
	// Loss of retained replay state is never silently repaired by the agent.
	if err = os.Remove(filepath.Join(directory, "holder-state.json")); err != nil {
		t.Fatal(err)
	}
	if _, ok := approve(h2, false, false); ok {
		t.Fatal("Agent recreated missing replay state")
	}
	if _, ok := approve(h2, true, false); ok {
		t.Fatal("Agent reinitialized existing sample state")
	}
	encoded, _ := json.Marshal(out2)
	if strings.Contains(string(encoded), f.credential) || strings.Contains(string(encoded), f.subject) {
		t.Fatal("Sample claims leaked into AI result")
	}
}
