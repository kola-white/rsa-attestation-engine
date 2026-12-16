import assert from "node:assert/strict";
import { test } from "node:test";
import { createHash } from "node:crypto";
import { authorizedPreview } from "../interoperability/stage4f/holder-consent.mjs";
import { decodeJwt } from "jose";
import { actualPreview } from "./fixtures/holder-preview-contract.mjs";
import { hash } from "../interoperability/stage4c/verify.mjs";
const now = 1800000000;
const preview = { id: "a".repeat(64), credentialFingerprint: "b".repeat(64), requestHash: "c".repeat(64), verifier: "verifier.synthetic.invalid", expires: now + 60, scope: "Entire signed credential", claims: { synthetic: true } };
const raw = JSON.stringify(preview);
const receipt = { version: 1, decision: "AUTHORIZED", ticketId: preview.id, previewSHA256: createHash("sha256").update(raw).digest("hex"), authorizedAt: now };
test("native consent receipt binds the exact preview and expires independently of the credential", () => {
  assert.equal(authorizedPreview(raw, receipt, now), preview.id);
  assert.equal(authorizedPreview(raw, receipt, now + 59), preview.id);
  assert.throws(() => authorizedPreview(raw, receipt, now + 60));
  const later = JSON.stringify({ ...preview, expires: now + 300 });
  const r = { ...receipt, previewSHA256: createHash("sha256").update(later).digest("hex") };
  assert.equal(authorizedPreview(later, r, now + 120), preview.id);
  assert.throws(() => authorizedPreview(later, r, now + 121));
});
test("decline, fabricated fields and future authorization cannot release a credential", () => {
  for (const r of [null, {}, { ...receipt, decision: "DECLINED" }, { ...receipt, version: 2 }, { ...receipt, ticketId: "d".repeat(64) }, { ...receipt, authorizedAt: now + 1 }, { ...receipt, authorizedAt: "1800000000" }, { ...receipt, override: true }])
    assert.throws(() => authorizedPreview(raw, r, now));
});
test("verifier, claim, scope, request and byte substitution invalidate prior authorization", () => {
  for (const patch of [{verifier:"other.synthetic.invalid"},{claims:{synthetic:false}},{scope:"changed"},{requestHash:"d".repeat(64)},{id:"e".repeat(64)}])
    assert.throws(() => authorizedPreview(JSON.stringify({...preview,...patch}), receipt, now));
  assert.throws(() => authorizedPreview(raw + "\n", receipt, now));
  assert.throws(() => authorizedPreview("x".repeat((2 << 20) + 1), receipt, now));
});

const produced = actualPreview(now);
const hex = (bytes) => createHash("sha256").update(bytes).digest("hex");
test("actual preview emits canonical application digests without changing bytes or ticket preimage", async () => {
  const f = await produced;
  const requestClaims = decodeJwt(f.signedRequest);
  const preimage = JSON.stringify([hash(f.signedRequest), hash(f.credential),
    requestClaims.client_id, requestClaims.dcql_query, requestClaims.exp]);
  for (const value of [f.ticket.id, f.ticket.credentialFingerprint, f.ticket.requestHash])
    assert.match(value, /^[a-f0-9]{64}$/);
  assert.equal(f.ticket.id, hex(preimage));
  assert.equal(f.ticket.credentialFingerprint, hex(f.credential));
  assert.equal(f.ticket.requestHash, hex(f.signedRequest));
  assert.notEqual(f.ticket.credentialFingerprint, hex(hash(f.credential)));
  assert.equal(f.ticket.credentialFingerprint, Buffer.from(hash(f.credential), "base64url").toString("hex"));
});
test("actual producer output passes strict receipt validation with exact raw-byte binding", async () => {
  const { ticket } = await produced;
  const raw = JSON.stringify(ticket);
  // Synthetic test receipt, not evidence of an actual human decision.
  const receipt = { version: 1, decision: "AUTHORIZED", ticketId: ticket.id,
    previewSHA256: hex(raw), authorizedAt: now };
  assert.equal(authorizedPreview(raw, receipt, now), ticket.id);
  for (const patch of [{ verifier: "other.synthetic.invalid" }, { scope: "changed" },
    { claims: { synthetic: true, changed: true } }, { requestHash: "f".repeat(64) }])
    assert.throws(() => authorizedPreview(JSON.stringify({ ...ticket, ...patch }), receipt, now));
  assert.throws(() => authorizedPreview(raw + "\n", receipt, now));
  assert.throws(() => authorizedPreview(raw, { ...receipt, decision: "DECLINED" }, now));
  assert.throws(() => authorizedPreview(raw, receipt, ticket.expires));
});
test("strict validators reject noncanonical application encodings even with matching synthetic receipts", async () => {
  const { ticket } = await produced;
  for (const field of ["id", "credentialFingerprint", "requestHash"])
    for (const value of [Buffer.from(ticket[field], "hex").toString("base64url"),
      ticket[field].toUpperCase(), ticket[field].slice(1), "g".repeat(64), ticket[field] + "00"]) {
      const changed = { ...ticket, [field]: value }, raw = JSON.stringify(changed);
      assert.throws(() => authorizedPreview(raw, { version: 1, decision: "AUTHORIZED",
        ticketId: changed.id, previewSHA256: hex(raw), authorizedAt: now }, now));
    }
});
test("actual JOSE holder proof retains base64url sd_hash over original credential bytes", async () => {
  const f = await produced;
  const proof = decodeJwt(f.protocolPresentation.split("~").at(-1));
  assert.equal(proof.sd_hash, hash(f.credential));
  assert.match(proof.sd_hash, /^[A-Za-z0-9_-]{43}$/);
  assert.deepEqual(Buffer.from(proof.sd_hash, "base64url"), Buffer.from(hex(f.credential), "hex"));
});
