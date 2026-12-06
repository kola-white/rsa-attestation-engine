import fs from "node:fs";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { verify, State, bindEvaluator, bindGenuineEvaluator } from "../stage4d/verify.mjs";
import { verify as presentation, Store } from "../stage4c/verify.mjs";
import { report } from "../stage4e/report.mjs";
const fixtures = JSON.parse(fs.readFileSync(process.argv[3]));
assert.equal(fixtures.syntheticTestMaterial, true);
let evaluations = 0;
for (const c of fixtures.cases) {
  const state = new State(), replay = new Store(), js = [];
  for (let n = 0; n < c.inputs.length; n++) {
    const p = c.inputs[n];
    js.push(c.mode ? await presentation(c.presentations[n], replay,
      (c.genuine ? bindGenuineEvaluator : bindEvaluator)(p, state)) : await verify(p, state));
  }
  const go = JSON.parse(execFileSync(process.argv[2], [], { input: JSON.stringify(c),
    env: { PATH: process.env.PATH }, maxBuffer: 32 << 20 }));
  assert.deepEqual(go, js, c.name);
  for (let n = 0; n < c.expected.length; n++)
    for (const [key, value] of Object.entries(c.expected[n]))
      assert.equal(key.split(".").reduce((r, k) => r?.[k], js[n]), value, `${c.name}:${key}`);
  if (c.name === "two-contexts-and-replay") {
    assert.match(report(js[0]).title, /^Credential presentation verified/);
    assert.equal(report(js[0]).synthetic, false);
    const bad = structuredClone(js[0]); bad.credential.credentialStatus = "STALE";
    assert.equal(report(bad).title, "Verification not completed");
    bad.credential.credentialStatus = "GOOD"; bad.credential.synthetic = true;
    assert.equal(report(bad).title, "Verification not completed");
  }
  evaluations += js.length * 2;
}
console.log(JSON.stringify({ syntheticTestMaterial: true, genuineAuthorityDemonstrated: false,
  node: process.version, cases: fixtures.cases.length, matchingEvaluations: evaluations,
  unchangedCredential: fixtures.unchangedCredential, allPass: true }));
