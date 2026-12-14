import assert from "node:assert/strict";
import { test } from "node:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createHash,generateKeyPairSync } from "node:crypto";
import { execFileSync } from "node:child_process";
import { validateProfile,prepareContext,submitSaved } from "../interoperability/mcp03/holder-transfer.mjs";
import { installProfile,prepareJob,submitJob,initializeState } from "../interoperability/mcp03/holder-install.mjs";

// Transport/packaging fixtures only. They do not represent an issued genuine
// credential, authenticated request, human authorization or external adoption.
const root=generateKeyPairSync("rsa",{modulusLength:3072}).publicKey;
const broker=generateKeyPairSync("rsa",{modulusLength:3072}).publicKey;
const hex=s=>createHash("sha256").update(s).digest("hex");
function fixture(){
  const now=Math.floor(Date.now()/1000);
  const profile={contract:"cvera.mcp03.holder-profile.v1",anchor:{issuer:"https://cvera.app",kid:"synthetic-test-root",synthetic:false,validFrom:now-600,validUntil:now+3600,
    key:{...root.export({format:"jwk"}),kid:"synthetic-test-root",alg:"RS256",use:"sig",key_ops:["verify"]}},
  policy:{issuer:"https://cvera.app",expectedSubject:"synthetic-transport-test-only",allowSynthetic:false,authorityMode:"CURRENT",minTrustVersion:1,minStatusVersion:1,trustURI:"https://public.cvera.invalid/trust.jwt"},
  broker:{kid:"mcp03-request-synthetic-test",key:broker.export({format:"pem",type:"spki"}),responseURI:"https://api.cvera.invalid/mcp03/holder/submit",validFrom:now-600,validUntil:now+3600},statusURL:"https://public.cvera.invalid/status.jwt"};
  const credential="a.b.c~",tenant="a".repeat(43),ref="b".repeat(43);
  const context={transactionRef:ref,expires:now+240,signedRequest:"a.b.c",verifier:{id:"cvera-"+tenant,kid:profile.broker.kid,key:profile.broker.key,responseURI:profile.broker.responseURI,allow:true}};
  const handoff={tenant,transferToken:"c".repeat(43),holderSubject:profile.policy.expectedSubject,credentialDigest:hex(credential),context};
  const preview=JSON.stringify({id:"d".repeat(64),verifier:context.verifier.id,expires:now+240,credentialFingerprint:hex(credential),requestHash:hex(context.signedRequest),claims:{synthetic:true},scope:"Synthetic transport fixture only",context});
  const receipt={version:1,decision:"AUTHORIZED",ticketId:"d".repeat(64),previewSHA256:hex(preview),authorizedAt:now};
  return {profile,handoff,credential,preview,receipt,proof:"a.b.c~d.e.f"};
}
function local(t){const dir=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),"cvera-mcp03-transfer-")));fs.chmodSync(dir,0o700);t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));return dir;}
function put(dir,name,value){const p=path.join(dir,name);fs.writeFileSync(p,typeof value==="string"?value:JSON.stringify(value),{mode:0o600});return p;}

test("profile installation obtains trust independently from fixed Cvera HTTPS metadata and refuses substitution",async t=>{
  const dir=local(t),{profile}=fixture(),download=put(dir,"download.json",profile),out=path.join(dir,"installed-profile.json");
  const template=structuredClone(profile);template.policy.expectedSubject="";
  const calls=[];await installProfile(download,out,async(url,options)=>{calls.push({url,options});return JSON.stringify(template);});
  assert.equal(calls[0].url,"https://api.cvera.app/mcp03/holder-profile");
  assert.ok(!JSON.stringify(calls).includes(profile.policy.expectedSubject));
  assert.deepEqual(JSON.parse(fs.readFileSync(out)),profile);
  template.broker.key=root.export({format:"pem",type:"spki"});
  await assert.rejects(installProfile(download,path.join(dir,"bad.json"),async()=>JSON.stringify(template)));
  assert.equal(fs.existsSync(path.join(dir,"bad.json")),false);
});

test("installed profile rejects incoming trust substitutions, weak/future keys and unsafe transport",()=>{
  const {profile}=fixture();assert.equal(validateProfile(profile),profile);
  for(const mutate of [p=>p.anchor.synthetic=true,p=>p.policy.allowSynthetic=true,p=>p.policy.now=1,
    p=>p.policy.expectedSubject="",p=>p.broker.validFrom+=7200,p=>p.anchor.validUntil=1,
    p=>p.policy.trustURI="http://attacker.invalid/trust",p=>p.statusURL+="?credential=bad",
    p=>p.broker.responseURI="https://attacker.invalid/wrong-path",p=>p.broker.key=root.export({format:"pem",type:"spki"}),
    p=>p.policy.maxTrustAgeSeconds=901,p=>p.key="incoming-trust"]){
    const received=structuredClone(profile);mutate(received);assert.throws(()=>validateProfile(received));
  }
});
test("preparation fetches fixed public endpoints only and does not authenticate a request or disclose a credential",async()=>{
  const f=fixture(),calls=[];
  const c=await prepareContext(f.profile,f.handoff,f.credential,async(url,options)=>{calls.push({url,options});return "a.b.c";});
  assert.deepEqual(calls.map(v=>v.url),[f.profile.policy.trustURI,f.profile.statusURL]);
  assert.ok(!JSON.stringify(calls).includes(f.handoff.transferToken));
  assert.equal(c.input.request,f.handoff.context.signedRequest);
  assert.equal(c.packet.policy.expectedSubject,f.profile.policy.expectedSubject);
  for(const mutate of [h=>h.context.verifier.key="incoming-key",h=>h.holderSubject="other-holder",h=>h.credentialDigest="0".repeat(64),h=>h.context.expires+=3600]){
    const handoff=structuredClone(f.handoff);mutate(handoff);let called=false;
    await assert.rejects(prepareContext(f.profile,handoff,f.credential,async()=>{called=true;return "a.b.c";}));assert.equal(called,false);
  }
});
test("private transfer uses saved native bytes and a header capability to the installed endpoint",async()=>{
  const f=fixture();let call;
  const result=await submitSaved(f.profile,f.handoff,f.proof,f.preview,f.receipt,async(url,options)=>{call={url,options};return JSON.stringify({presentationRef:"e".repeat(43),status:"SUBMITTED"});});
  assert.equal(result.status,"SUBMITTED");assert.equal(call.url,f.profile.broker.responseURI);
  assert.equal(call.options.headers.Authorization,"Bearer "+f.handoff.transferToken);
  assert.ok(!call.url.includes(f.handoff.transferToken));assert.equal(JSON.parse(call.options.body).preview,f.preview);
  await assert.rejects(submitSaved(f.profile,f.handoff,f.proof,f.preview,{...f.receipt,previewSHA256:"0".repeat(64)},()=>assert.fail("changed disclosure sent")));
});
test("holder preparation requires existing history, protects the imported download and cannot overwrite a job",async t=>{
  const dir=local(t),f=fixture();const profile=put(dir,"profile.json",f.profile),handoff=put(dir,"download.json",f.handoff);put(dir,"credential.sd-jwt",f.credential);
  fs.chmodSync(handoff,0o644);
  await assert.rejects(prepareJob(profile,handoff,dir,"credential.sd-jwt","state.json",async()=>"a.b.c"));
  put(dir,"state.json",{requests:[],inputs:[]});
  const result=await prepareJob(profile,handoff,dir,"credential.sd-jwt","state.json",async()=>"a.b.c");
  assert.equal(result.authorizationObtained,false);assert.equal(fs.statSync(handoff).mode&0o777,0o600);
  const cfg=JSON.parse(fs.readFileSync(path.join(dir,"mcp03-"+result.transactionRef,"holder-config.json")));
  assert.equal(cfg.state,"/holder/state.json");assert.equal(cfg.policy.expectedSubject,f.profile.policy.expectedSubject);
  await assert.rejects(prepareJob(profile,handoff,dir,"credential.sd-jwt","state.json",async()=>"a.b.c"));
  await assert.rejects(prepareJob(profile,handoff,dir,"../credential.sd-jwt","state.json",async()=>"a.b.c"));
});
test("ambiguous transfer resends the exact saved proof, records confirmation once and refuses changed proof",async t=>{
  const dir=local(t),f=fixture(),ref=f.handoff.context.transactionRef,job=path.join(dir,"mcp03-"+ref);fs.mkdirSync(job,{mode:0o700});
  put(job,"profile.json",f.profile);put(job,"handoff.json",f.handoff);
  put(job,"prepared.json",{profileSHA256:hex(JSON.stringify(f.profile))});
  put(job,"presentation.sd-jwt",f.proof);put(job,"preview.json",f.preview);put(job,"consent.json",f.receipt);
  const sent=[];
  await assert.rejects(submitJob(dir,ref,async(url,options)=>{sent.push(options.body);throw Error("lost confirmation");}));
  assert.equal(fs.existsSync(path.join(job,"transfer-attempt.json")),true);
  const result=await submitJob(dir,ref,async(url,options)=>{sent.push(options.body);return JSON.stringify({presentationRef:"e".repeat(43),status:"SUBMITTED"});});
  assert.equal(result.transferConfirmed,true);assert.equal(sent[0],sent[1]);
  assert.equal((await submitJob(dir,ref,()=>assert.fail("confirmed proof resent"))).reconciled,true);
  put(job,"presentation.sd-jwt","a.b.c~x.y.z");
  await assert.rejects(submitJob(dir,ref,()=>assert.fail("different proof resent")));
});
test("initialization cannot reset missing or existing history and invalid credentials leave no install marker",async t=>{
  const dir=local(t),f=fixture(),profile=put(dir,"profile.json",f.profile);put(dir,"credential.sd-jwt",f.credential);put(dir,"holder-public.json",root.export({format:"jwk"}));
  await assert.rejects(initializeState(profile,dir,"credential.sd-jwt","state.json",async()=>"a.b.c"));
  assert.equal(fs.existsSync(path.join(dir,"state.json.installed")),false);
  put(dir,"state.json.installed",{});
  await assert.rejects(initializeState(profile,dir,"credential.sd-jwt","state.json",()=>assert.fail("missing state reinitialized")));
});

test("explicit holder-state installation reuses genuine-policy verification and existing holder-key binding with synthetic test material",async t=>{
  const corpus=JSON.parse(execFileSync(process.execPath,[new URL("../interoperability/stage4f/generate-policy-fixtures.mjs",import.meta.url).pathname,"--live-clock"],{encoding:"utf8",maxBuffer:16<<20}));
  assert.equal(corpus.syntheticTestMaterial,true);assert.equal(corpus.genuineAuthorityDemonstrated,false);
  const packet=corpus.cases.find(c=>c.name==="good").inputs[0],f=fixture(),dir=local(t);
  const profile={...f.profile,anchor:packet.anchor,policy:{...packet.policy,minTrustVersion:1,minStatusVersion:1}};delete profile.policy.now;
  const profilePath=put(dir,"profile.json",profile);
  put(dir,"credential.sd-jwt",packet.credential);
  const claims=JSON.parse(Buffer.from(packet.credential.split(".")[1],"base64url"));
  put(dir,"holder-public.json",claims.cnf.jwk);
  const transport=async url=>url===profile.policy.trustURI?packet.trustMaterial.jws:packet.statusMaterial.jws;
  assert.deepEqual(await initializeState(profilePath,dir,"credential.sd-jwt","holder.state",transport),{initialized:true,credentialIssued:false,authorizationObtained:false});
  assert.equal(JSON.parse(fs.readFileSync(path.join(dir,"holder.state"))).inputs.length,1);
  await assert.rejects(initializeState(profilePath,dir,"credential.sd-jwt","holder.state",()=>assert.fail("existing state reset")));
  put(dir,"holder-public.json",root.export({format:"jwk"}));
  await assert.rejects(initializeState(profilePath,dir,"credential.sd-jwt","different.state",transport));
  assert.equal(fs.existsSync(path.join(dir,"different.state.installed")),false);
});
