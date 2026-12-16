import fs from "node:fs";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { verify, State, bindEvaluator, bindGenuineEvaluator } from "../stage4d/verify.mjs";
import { verify as presentation, Store, hash } from "../stage4c/verify.mjs";
import { report } from "../stage4e/report.mjs";
import { context } from "../stage4e/client.mjs";
import { verifyRetained } from "../stage4e/session.mjs";
const fixtures = JSON.parse(fs.readFileSync(process.argv[3]));
assert.equal(fixtures.syntheticTestMaterial, true);
let evaluations = 0;
let retainedEvaluations = 0;
let localCliChecks = 0;
for (const c of fixtures.cases) {
  const state = new State(), replay = new Store(), js = [];
  for (let n = 0; n < c.inputs.length; n++) {
    const p = c.inputs[n];
    js.push(c.mode ? await presentation(c.presentations[n], replay,
      (c.genuine ? bindGenuineEvaluator : bindEvaluator)(p, state)) : await verify(p, state));
  }
  const goDir = c.genuine ? fs.mkdtempSync("/tmp/cvera-stage4f-go-state-") : null;
  if (goDir) fs.chmodSync(goDir,0o700);
  const invokeGo = () => JSON.parse(execFileSync(process.argv[2], goDir ? ["--state-dir",goDir] : [], { input: JSON.stringify(c),
    env: { PATH: process.env.PATH }, maxBuffer: 32 << 20 }));
  const go = invokeGo();
  assert.deepEqual(go, js, c.name);
  for (let n = 0; n < c.expected.length; n++)
    for (const [key, value] of Object.entries(c.expected[n]))
      assert.equal(key.split(".").reduce((r, k) => r?.[k], js[n]), value, `${c.name}:${key}`);
  if (c.name === "two-contexts-and-replay") {
    assert.match(report(js[0]).title, /^Credential presentation verified/);
    assert.equal(report(js[0]).synthetic, false);
    const bad = structuredClone(js[0]); bad.credential.credentialStatus = "STALE";
    assert.equal(report(bad).title, "Verification not completed");
    const dir = fs.mkdtempSync("/tmp/cvera-stage4f-retained-");fs.chmodSync(dir,0o700);
    try {
      const input = c.presentations[0], configured = context(c.inputs[0], input.request, input.verifiers, input.base.policy.now);
      fs.mkdirSync(dir+"/go",{mode:0o700});
      const checkRetained = async (packet,field,expected) => {
        const conf = context(packet,input.request,input.verifiers,input.base.policy.now);
        const javascript = await verifyRetained(dir+"/state.json",conf,input.presentation,bindGenuineEvaluator);
        const golang = JSON.parse(execFileSync(process.argv[2],["--state-dir",dir+"/go"],{
          input:JSON.stringify({genuine:true,mode:"presentation",inputs:[packet],presentations:[input]}),
          env:{PATH:process.env.PATH},maxBuffer:32<<20}))[0];
        assert.deepEqual(golang,javascript,"retained independent outcomes differ");
        assert.equal(field.split(".").reduce((r,k)=>r?.[k],javascript),expected);
        retainedEvaluations+=2;
      };
      await checkRetained(c.inputs[0],"overall","ACCEPTED_PRESENTATION");
      await checkRetained(c.inputs[0],"transactionBinding","REPLAYED");
      const revoked = fixtures.cases.find(x=>x.name==="revoked-signature-remains-valid").inputs[0];
      await checkRetained(revoked,"credential.credentialStatus","REVOKED");
      await checkRetained(c.inputs[0],"credential.credentialStatus","INVALID");
      const write = (name, value) => {
        fs.writeFileSync(dir+"/"+name, typeof value === "string" ? value : JSON.stringify(value), {mode:0o600,flag:"wx"});
        return dir+"/"+name;
      };
      const packet = c.inputs[0];
      const conf = { anchor:packet.anchor, policy:packet.policy,
        credential:write("credential.sd-jwt",packet.credential),
        material:write("material.json",{trustMaterial:packet.trustMaterial,statusMaterial:packet.statusMaterial}),
        request:write("request.jwt",input.request),verifiers:write("verifiers.json",input.verifiers),
        state:dir+"/holder-cli.state" };
      const configPath = write("holder-config.json",conf);
      const cli = (...args) => JSON.parse(execFileSync(process.execPath,[new URL("holder-cli.mjs",import.meta.url).pathname,...args],{
        encoding:"utf8",env:{PATH:process.env.PATH},stdio:["pipe","pipe","pipe"]}));
      assert.deepEqual(cli("preview",configPath,dir+"/preview.json"),{previewWritten:true,authorizationRequired:true});
      const preview = JSON.parse(fs.readFileSync(dir+"/preview.json"));
      assert.equal(preview.credentialFingerprint,Buffer.from(hash(packet.credential),"base64url").toString("hex"));
      assert.equal(preview.verifier,input.transaction.verifier);
      localCliChecks++;
      const declined=write("declined-native-receipt.json",{
        version:1,decision:"DECLINED",ticketId:preview.id,
        previewSHA256:hash(fs.readFileSync(dir+"/preview.json","utf8")),authorizedAt:input.base.policy.now,
      });
      assert.throws(()=>cli("present-authorized",configPath,dir+"/preview.json",declined,
        dir+"/no-holder-key-present",dir+"/forbidden-presentation.sd-jwt"));
      assert.equal(fs.existsSync(dir+"/forbidden-presentation.sd-jwt"),false);
      localCliChecks++;
      conf.state=dir+"/verifier-cli.state";
      const verifierConfig=write("verifier-config.json",conf);
      const presentationPath=write("presentation.sd-jwt",input.presentation);
      assert.match(cli("verify",verifierConfig,presentationPath).title,/^Credential presentation verified/);
      localCliChecks++;
      const denied=cli("verify",verifierConfig,presentationPath);
      assert.equal(denied.title,"Verification not completed");
      localCliChecks++;
      const hostile={...packet,policy:{...packet.policy,now:0}};
      conf.material=write("hostile-material.json",hostile);
      const hostileConfig=write("hostile-config.json",conf);
      assert.throws(()=>cli("preview",hostileConfig,dir+"/forbidden-preview.json"));
      assert.equal(fs.existsSync(dir+"/forbidden-preview.json"),false);
      localCliChecks++;
    } finally {fs.rmSync(dir,{recursive:true});}
    bad.credential.credentialStatus = "GOOD"; bad.credential.synthetic = true;
    assert.equal(report(bad).title, "Verification not completed");
  }
  evaluations += js.length * 2;
  if(goDir)fs.rmSync(goDir,{recursive:true});
}
console.log(JSON.stringify({ syntheticTestMaterial: true, genuineAuthorityDemonstrated: false,
  node: process.version, cases: fixtures.cases.length, retainedScenarios: retainedEvaluations/2,
  vectorMatchingEvaluations: evaluations, retainedMatchingEvaluations: retainedEvaluations,
  matchingEvaluations: evaluations+retainedEvaluations,
  localCliChecks,
  publicationProjectionScenarios: fixtures.publicationProjectionScenarios ?? 0,
  credentialReuseScope: "two-contexts-and-replay fixture; the separate Go projection corpus retains its own unchanged synthetic credential",
  unchangedCredential: fixtures.unchangedCredential, genuinePolicyRetainedReplay: "PASS", goRestartReplay: "PASS", allPass: true }));
