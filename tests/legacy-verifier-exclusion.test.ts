import assert from "node:assert/strict";
import test from "node:test";
import { verifyAttestationJws } from "../pkg/verification/verify";

test("legacy entry point never establishes credential reliance or fetches trust", async () => {
  const original = globalThis.fetch;
  globalThis.fetch = async () => { throw new Error("unexpected retrieval"); };
  try {
    for (const input of ["", "malformed", "header.payload.signature", "signed-credential~"]) {
      assert.deepEqual(await verifyAttestationJws(input), {
        ok: false, code: "LEGACY_VERIFIER_UNSUPPORTED",
      });
    }
  } finally {
    globalThis.fetch = original;
  }
});
