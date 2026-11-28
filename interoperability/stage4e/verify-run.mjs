// Keyless, accountless verifier process with only explicit public inputs.
import fs from "node:fs";
import { execFileSync } from "node:child_process";
import assert from "node:assert/strict";
import { State, bindEvaluator } from "../stage4d/verify.mjs";
import { verify, Store } from "../stage4c/verify.mjs";
const [binary, file] = process.argv.slice(2),
  s = JSON.parse(fs.readFileSync(file)),
  state = new State(),
  store = new Store(),
  js = [];
for (let i = 0; i < s.inputs.length; i++)
  js.push(
    await verify(s.presentations[i], store, bindEvaluator(s.inputs[i], state)),
  );
const go = JSON.parse(
  execFileSync(binary, [], { input: JSON.stringify(s), encoding: "utf8" }),
);
assert.deepEqual(go, js);
assert.equal(go[0].overall, "ACCEPTED_SYNTHETIC_PRESENTATION");
assert.equal(go[1].overall, "ACCEPTED_SYNTHETIC_PRESENTATION");
assert.equal(go[2].credential.credentialStatus, "REVOKED");
assert.equal(go[2].credential.cryptographicIntegrity, "VALID");
console.log(
  JSON.stringify({
    node: process.version,
    evaluations: go.length * 2,
    matching: true,
    decisions: go.map((x) => x.overall),
    status: go.map((x) => x.credential.credentialStatus),
    crypto: go.map((x) => x.credential.cryptographicIntegrity),
  }),
);
