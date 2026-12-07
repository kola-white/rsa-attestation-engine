import assert from "node:assert/strict";
import { test } from "node:test";
import { createHash } from "node:crypto";
import { authorizedPreview } from "../interoperability/stage4f/holder-consent.mjs";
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
