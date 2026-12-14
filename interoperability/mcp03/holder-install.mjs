// Local preparation for the existing Stage 4F holder broker. No vault access,
// signer, account creation, human decision or remote activation occurs here.
import fs from "node:fs";
import path from "node:path";
import { createHash, createPublicKey } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { privateWrite } from "../stage4e/vault.mjs";
import { State, verify } from "../stage4d/verify.mjs";
import { prepareContext, validateProfile, exchange, submitSaved } from "./holder-transfer.mjs";

const hash=s=>createHash("sha256").update(s).digest("hex");
const ref=s=>typeof s==="string"&&/^[A-Za-z0-9_-]{43}$/.test(s);
function directory(dir) {
  if(!path.isAbsolute(dir)||fs.realpathSync(dir)!==dir)throw Error("Existing private holder directory required");
  const st=fs.lstatSync(dir);
  if(!st.isDirectory()||st.mode&0o077||st.uid!==process.getuid())throw Error("Existing private holder directory required");
}
function relative(dir,name) {
  if(typeof name!=="string"||name.length>256||!name.split("/").every(s=>/^[A-Za-z0-9._-]+$/.test(s)&&s!=="."&&s!==".."))throw Error("Holder-local relative path required");
  const full=path.join(dir,name);directory(path.dirname(full));return full;
}
export function readPrivate(file,max=2<<20,importDownload=false) {
  if(!path.isAbsolute(file)||fs.realpathSync(file)!==file)throw Error("Local regular file required");
  const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
  try{
    const st=fs.fstatSync(fd);
    if(!st.isFile()||st.uid!==process.getuid()||st.size>max||(!importDownload&&(st.mode&0o077)))throw Error("Private bounded holder file required");
    // The user explicitly imports this browser download. Protect the original
    // as well as the private copy; never delete or overwrite its contents.
    if(importDownload){fs.fchmodSync(fd,0o600);fs.fsyncSync(fd);}
    const out=fs.readFileSync(fd,"utf8");if(Buffer.byteLength(out)>max)throw Error("Holder file too large");return out;
  }finally{fs.closeSync(fd);}
}
function profileFrom(file){const p=JSON.parse(readPrivate(file,32768));validateProfile(p);return p;}
function syncDir(dir){const fd=fs.openSync(dir,"r");try{fs.fsyncSync(fd);}finally{fs.closeSync(fd);}}

// Independent fixed HTTPS bootstrap, separate from any received handoff or
// credential. Never use a URL supplied in the downloaded profile to obtain its
// trust template. The private subject is subsequently checked by the original
// credential evaluator and existing holder-key binding during installation.
export async function installProfile(download,output,transport=exchange){
	const p=JSON.parse(readPrivate(download,32768,true));validateProfile(p);
	const template=JSON.parse(await transport("https://api.cvera.app/mcp03/holder-profile",{headers:{Accept:"application/json","Cache-Control":"no-cache"},max:32768}));
	const expected=structuredClone(p);expected.policy.expectedSubject="";
	if(!isDeepStrictEqual(expected,template))throw Error("Downloaded profile differs from independently retrieved Cvera trust metadata");
	privateWrite(output,JSON.stringify(p,null,2)+"\n");
	return {profileInstalled:true,credentialIssued:false,authorizationObtained:false};
}

export async function initializeState(profileFile,data,credentialName,stateName,transport=exchange){
  directory(data);const p=profileFrom(profileFile);
  const source=relative(data,credentialName),state=relative(data,stateName),marker=state+".installed";
  if(fs.existsSync(state)||fs.existsSync(marker))throw Error("Existing holder history cannot be initialized again");
  const credential=readPrivate(source,512<<10).replace(/\r?\n$/,"");
  const publicHolder=JSON.parse(readPrivate(path.join(data,"holder-public.json"),16384));
  const [trust,status]=await Promise.all([transport(p.policy.trustURI),transport(p.statusURL)]);
  const packet={anchor:p.anchor,policy:{...p.policy,now:Math.floor(Date.now()/1000)},credential,
    trustMaterial:{availability:"AVAILABLE",jws:trust},statusMaterial:{availability:"AVAILABLE",jws:status}};
  const result=await verify(packet,new State());
  if(!result.credential.eligibleWithoutHolder)throw Error("Existing genuine credential acceptance required");
  // Read cnf only after the original engine authenticated the credential. The
  // holder-public file was retained by the existing local key/vault mechanism.
  const claims=JSON.parse(Buffer.from(credential.split(".")[1],"base64url").toString("utf8"));
  const a=createPublicKey({key:claims.cnf?.jwk,format:"jwk"}).export({format:"der",type:"spki"});
  const b=createPublicKey({key:publicHolder,format:"jwk"}).export({format:"der",type:"spki"});
  if(!a.equals(b))throw Error("Credential differs from the existing holder key");
  privateWrite(marker,JSON.stringify({contract:"cvera.mcp03.holder-state-install.v1",profileSHA256:hash(JSON.stringify(p)),credentialSHA256:hash(credential),state:stateName,utc:new Date().toISOString()})+"\n");
  // Marker first: a partial installation or later missing state cannot cause
  // an automatic fresh start. Preserve both files for explicit reconciliation.
  privateWrite(state,JSON.stringify({requests:[],inputs:[packet]})+"\n");
  return {initialized:true,credentialIssued:false,authorizationObtained:false};
}

export async function prepareJob(profileFile,handoffFile,data,credentialName,stateName,transport=exchange){
  directory(data);const p=profileFrom(profileFile);
  const source=relative(data,credentialName),state=relative(data,stateName);
  readPrivate(state,8<<20); // No silent holder replay-state initialization.
  const handoff=JSON.parse(readPrivate(handoffFile,32768,true));
  if(!ref(handoff?.context?.transactionRef))throw Error("Private request reference required");
  const credential=readPrivate(source,512<<10).replace(/\r?\n$/,"");
  const c=await prepareContext(p,handoff,credential,transport);
  const name="mcp03-"+handoff.context.transactionRef,job=path.join(data,name);
  fs.mkdirSync(job,{mode:0o700});syncDir(data); // exclusive; partial jobs are retained
  const write=(name,value)=>privateWrite(path.join(job,name),typeof value==="string"?value:JSON.stringify(value,null,2)+"\n");
  write("profile.json",p);write("handoff.json",handoff);write("request.jwt",c.input.request);
  write("verifiers.json",c.input.verifiers);write("material.json",{trustMaterial:c.packet.trustMaterial,statusMaterial:c.packet.statusMaterial});
  write("holder-config.json",{anchor:p.anchor,policy:p.policy,credential:"/holder/"+credentialName,state:"/holder/"+stateName,
    request:"/holder/"+name+"/request.jwt",verifiers:"/holder/"+name+"/verifiers.json",material:"/holder/"+name+"/material.json"});
  write("prepared.json",{contract:"cvera.mcp03.holder-job.v1",transactionRef:handoff.context.transactionRef,
    profileSHA256:hash(JSON.stringify(p)),credentialSHA256:hash(credential),state:stateName});
  return {prepared:true,transactionRef:handoff.context.transactionRef,authorizationObtained:false};
}

export async function submitJob(data,transactionRef,transport=exchange){
  directory(data);if(!ref(transactionRef))throw Error("Private request reference required");
  const job=path.join(data,"mcp03-"+transactionRef);directory(job);
  const p=profileFrom(path.join(job,"profile.json")),handoff=JSON.parse(readPrivate(path.join(job,"handoff.json"),32768));
  if(handoff.context?.transactionRef!==transactionRef)throw Error("Saved request differs");
  const prepared=JSON.parse(readPrivate(path.join(job,"prepared.json"),4096));
  if(prepared.profileSHA256!==hash(JSON.stringify(p)))throw Error("Installed profile changed; reconcile saved job");
  const raw=readPrivate(path.join(job,"presentation.sd-jwt"),512<<10),preview=readPrivate(path.join(job,"preview.json"));
  const receipt=JSON.parse(readPrivate(path.join(job,"consent.json"),4096));
  const uploadHash=hash(JSON.stringify({presentation:raw,preview,receipt})),attempt=path.join(job,"transfer-attempt.json"),confirmed=path.join(job,"transfer-confirmed.json");
  if(fs.existsSync(attempt)){
    if(JSON.parse(readPrivate(attempt,4096)).uploadSHA256!==uploadHash)throw Error("Original proof changed; do not retransmit");
  }else privateWrite(attempt,JSON.stringify({uploadSHA256:uploadHash,utc:new Date().toISOString()})+"\n");
  if(fs.existsSync(confirmed)){
    const saved=JSON.parse(readPrivate(confirmed,4096));
    if(saved.uploadSHA256!==uploadHash||!ref(saved.result?.presentationRef)||saved.result.status!=="SUBMITTED")throw Error("Saved confirmation differs");
    return {transferConfirmed:true,reconciled:true};
  }
  const result=await submitSaved(p,handoff,raw,preview,receipt,transport);
  privateWrite(confirmed,JSON.stringify({uploadSHA256:uploadHash,result,utc:new Date().toISOString()})+"\n");
  return {transferConfirmed:true,reconciled:false};
}
