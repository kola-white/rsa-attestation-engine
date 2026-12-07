import assert from "node:assert/strict";
import { test } from "node:test";
import { EvidenceReviewClient, ReviewError, type Binding } from "../apps/evt-ui-expo/src/api/evidenceReview";

// Synthetic transport fixtures only; the UI is not a cryptographic verifier.
const principal = "22222222-2222-4222-8222-222222222222";
const binding: Binding = {
  bindingId: "33333333-3333-4333-8333-333333333333", requestId: "44444444-4444-4444-8444-444444444444",
  subjectId: "55555555-5555-4555-8555-555555555555", employerId: "synthetic-organization",
  issuerId: "https://cvera.app", claimType: "employment.role", reviewContext: "AUTHORITATIVE", reviewerEligible: true,
  requestVersion: 1, claimDigest: "a".repeat(64), contextValid: true, requiredCheck: true, claimSnapshot: null,
};
const readiness = { eligible: true, evidenceReady: true, signingEnabled: true, reason: "AUTHORIZED", authorityDecision: "AUTHORIZED",
  authorityGrantId: "synthetic-private-authority-reference", authorityRecordingPosition: 3,
  manualPolicy: "MANUAL_REVIEW_PILOT_V1", manifestId: "66666666-6666-4666-8666-666666666666", manifestDigest: "b".repeat(64) };
const credential = ["syntheticheader", "syntheticpayload", "syntheticsignature"].join(".") + "~";
const issued = { credentialId: "77777777-7777-4777-8777-777777777777", credential, mediaType: "application/dc+sd-jwt",
  policy: "employment.authoritative/manual-evidence-pilot/v1", scanPolicy: "MANUAL_REVIEW_PILOT_V1" };
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
const client = (transport: typeof fetch) => new EvidenceReviewClient("https://api.example.test", "SYNTHETIC_SESSION", transport);

test("readiness and issuance use only the existing bound routes and return an operation receipt without raw credential", async () => {
  const calls: string[] = [];
  const c = client((async (url, init) => {
    const path = String(url); calls.push(path);
    assert.equal(init?.method, "POST"); assert.equal(init?.credentials, "omit"); assert.equal(init?.redirect, "error"); assert.equal(init?.cache, "no-store");
    assert.deepEqual(JSON.parse(String(init?.body)), { employer_id: binding.employerId });
    assert.equal((init?.headers as Record<string, string>).Authorization, "Bearer SYNTHETIC_SESSION");
    return json(path.endsWith("evidence-eligibility") ? readiness : issued);
  }) as typeof fetch);
  assert.deepEqual(await c.prepareIssuance(binding, principal), { eligible: true, evidenceReady: true, signingEnabled: true, reason: "AUTHORIZED" });
  const receipt = await c.issueCredential(binding, principal);
  assert.deepEqual(receipt, { credentialId: issued.credentialId, mediaType: "application/dc+sd-jwt" });
  assert.ok(!JSON.stringify(receipt).includes(credential));
  assert.deepEqual(calls, ["evidence-eligibility", "issue-evidence"].map(x => `https://api.example.test/v1/employer/requests/${binding.requestId}/${x}`));
});

test("synthetic, self-review, invalid, unassigned and wrong-profile contexts cannot initiate issuance requests", async () => {
  let calls = 0;
  const c = client((async () => { calls++; return json(issued); }) as typeof fetch);
  for (const b of [{ ...binding, reviewContext: "SIMULATED_UAT" }, { ...binding, subjectId: principal }, { ...binding, reviewerEligible: false },
    { ...binding, contextValid: false }, { ...binding, requiredCheck: false }, { ...binding, requestId: "../other" }, { ...binding, claimType: "other" },
    { ...binding, issuerId: "https://untrusted.example" }]) {
    for (const op of [() => c.prepareIssuance(b as Binding, principal), () => c.issueCredential(b as Binding, principal)]) {
      await assert.rejects(op, (e: unknown) => e instanceof ReviewError && e.status === 403);
    }
  }
  assert.equal(calls, 0);
});

test("missing and contradictory readiness cannot become positive readiness", async () => {
  for (const data of [{ ...readiness, eligible: "true" }, { ...readiness, authorityDecision: "UNKNOWN" }, { ...readiness, evidenceReady: false },
    { ...readiness, eligible: false }, { ...readiness, authorityGrantId: "" }, { ...readiness, authorityRecordingPosition: 0 },
    { ...readiness, manualPolicy: "override" }, { ...readiness, manifestId: null }, { ...readiness, manifestDigest: "invalid" }]) {
    await assert.rejects(() => client((async () => json(data)) as typeof fetch).prepareIssuance(binding, principal), ReviewError);
  }
  assert.equal((await client((async () => json({ eligible: false, evidenceReady: false, signingEnabled: false, reason: "UNAVAILABLE" })) as typeof fetch).prepareIssuance(binding, principal)).eligible, false);
});

test("malformed success and execution failures preserve ambiguous-issuance state and do not leak response contents", async () => {
  for (const data of [{ ...issued, credentialId: "not-an-id" }, { ...issued, credential: "invalid" }, { ...issued, mediaType: "application/pdf" },
    { ...issued, policy: "override" }, { ...issued, scanPolicy: "unrecognized" }]) {
    await assert.rejects(() => client((async () => json(data)) as typeof fetch).issueCredential(binding, principal), (e: unknown) => e instanceof ReviewError && e.uncertain);
  }
  for (const status of [401, 403, 404, 409, 503]) {
    let calls = 0;
    await assert.rejects(() => client((async () => { calls++; return json({ error: "PROTECTED_RESPONSE" }, status); }) as typeof fetch).issueCredential(binding, principal),
      (e: unknown) => e instanceof ReviewError && e.uncertain === (status >= 500) && !e.message.includes("PROTECTED_RESPONSE"));
    assert.equal(calls, 1);
  }
  await assert.rejects(() => client((async () => { throw Error("PROTECTED_NETWORK_DETAIL"); }) as typeof fetch).issueCredential(binding, principal),
    (e: unknown) => e instanceof ReviewError && e.uncertain && !e.message.includes("PROTECTED_NETWORK_DETAIL"));
});
