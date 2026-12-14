import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { enrichPreview } from "../interoperability/mcp03/handoff.mjs";

const hex = v => createHash("sha256").update(v).digest("hex");
const hash = v => createHash("sha256").update(v).digest("base64url");
function setup() {
  const tenant = "a".repeat(43), credential = "synthetic-context-binding-fixture~";
  const h = { transactionRef: "b".repeat(43), purpose: "CONSENTED_ROLE_VERIFICATION", recipient: "Synthetic recipient <&> Å 😀", aiClient: "Synthetic client", disclosurePolicy: "Full credential to Cvera for verification; technical checks to the AI client; authorized role context in the recipient's private receipt.", expires: 1800000240, verifier: { id: "cvera-" + tenant, kid: "local-test", key: "synthetic-not-a-production-key", responseURI: "https://cvera.invalid/mcp03/holder/submit", allow: true } };
  const state = createHash("sha256").update("cvera.mcp03.context.v1|" + [h.transactionRef, tenant, h.purpose, h.recipient, h.aiClient, h.disclosurePolicy].map(hex).join("|")).digest("base64url");
  // A payload-only fixture tests metadata binding, not request authentication.
  // Real request authentication remains in the established engine before this
  // adapter is called; no genuine or cryptographic acceptance is asserted here.
  h.signedRequest = "header." + Buffer.from(JSON.stringify({ state, exp: h.expires, client_id: h.verifier.id })).toString("base64url") + ".signature";
  const handoff = { contract: "cvera.mcp03.presentation-access.v1", context: h, tenant, transferToken: "c".repeat(43), credentialDigest: hex(credential), holderSubject: "synthetic-holder" };
  const c = { input: { request: h.signedRequest, base: { credential }, verifiers: [h.verifier] }, packet: { policy: { expectedSubject: handoff.holderSubject } } };
  const preview = { id: hash("synthetic-ticket"), verifier: h.verifier.id, expires: h.expires, credentialFingerprint: hash(credential), requestHash: hash(h.signedRequest), scope: "Entire signed credential", claims: { synthetic: true } };
  return { handoff, c, preview };
}
test("private disclosure preview binds recipient, purpose and AI context without exposing its transfer capability", () => {
  const { handoff, c, preview } = setup();
  const result = enrichPreview(handoff, c, preview);
  assert.deepEqual(result.context, handoff.context);
  assert.ok(!JSON.stringify(result).includes(handoff.transferToken));
});
test("handoff cannot substitute recipient, tenant, disclosure, credential, subject or verifier policy", () => {
  for (const mutate of [
    h => h.context.recipient = "Other recipient",
    h => h.context.aiClient = "Other client",
    h => h.context.purpose = "HIRING_DECISION",
    h => h.context.disclosurePolicy = "Hide disclosure",
    h => h.tenant = "e".repeat(43),
    h => h.holderSubject = "other-subject",
    h => h.credentialDigest = "f".repeat(64),
    h => h.context.verifier.key = "incoming-key",
    h => h.context.expires++,
    h => h.trust = { allowSynthetic: false },
  ]) {
    const { handoff, c, preview } = setup();
    const received = structuredClone(handoff);mutate(received);
    assert.throws(() => enrichPreview(received, c, preview));
  }
});
