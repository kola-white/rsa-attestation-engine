// Transport around the existing offline holder client. This module has no
// private-key/vault access, evaluator replacement or caller-selected endpoints.
import https from "node:https";
import { createHash, createPublicKey } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { context } from "../stage4e/client.mjs";
import { authorizedPreview } from "../stage4f/holder-consent.mjs";
import { publicKey } from "../stage4d/verify.mjs";

const exact = (v, keys) => v && typeof v === "object" && !Array.isArray(v)
  && Object.keys(v).sort().join() === keys.split(",").sort().join();
const ref = s => typeof s === "string" && /^[A-Za-z0-9_-]{43}$/.test(s);
const hex = s => createHash("sha256").update(s).digest("hex");
function uri(value) {
  const u = new URL(value);
  if (u.protocol !== "https:" || !u.hostname || u.username || u.password || u.search || u.hash)
    throw Error("Installed HTTPS endpoint required");
  return u;
}

// This profile is installed locally through the trusted holder distribution,
// never obtained from a handoff, credential, AI tool input or token payload.
export function validateProfile(p, now = Math.floor(Date.now()/1000)) {
  if (!exact(p,"contract,anchor,policy,broker,statusURL") || p.contract !== "cvera.mcp03.holder-profile.v1"
    || p.anchor?.synthetic !== false || p.policy?.allowSynthetic !== false
    || p.anchor.validFrom === undefined || p.anchor.validUntil === undefined
    || !Number.isSafeInteger(p.anchor.validFrom) || !Number.isSafeInteger(p.anchor.validUntil)
    || now < p.anchor.validFrom || now >= p.anchor.validUntil
    || "now" in p.policy || typeof p.policy.expectedSubject !== "string" || !p.policy.expectedSubject
    || p.policy.issuer !== "https://cvera.app"
    || p.policy.expectedSubject.length > 256 || !["CURRENT","ISSUANCE_TIME"].includes(p.policy.authorityMode)
    || !Number.isSafeInteger(p.policy.minTrustVersion) || p.policy.minTrustVersion < 1
    || !Number.isSafeInteger(p.policy.minStatusVersion) || p.policy.minStatusVersion < 1
    || !exact(p.broker,"kid,key,responseURI,validFrom,validUntil")
    || typeof p.broker.kid !== "string" || !p.broker.kid.startsWith("mcp03-request-")
    || p.broker.kid.length > 128 || !Number.isSafeInteger(p.broker.validFrom)
    || !Number.isSafeInteger(p.broker.validUntil) || p.broker.validFrom > now || p.broker.validUntil <= now)
    throw Error("Current installed genuine holder profile required");
  for (const max of [p.policy.maxTrustAgeSeconds,p.policy.maxStatusAgeSeconds])
    if (max !== undefined && (!Number.isSafeInteger(max) || max < 1 || max > 900)) throw Error("Invalid freshness limit");
  uri(p.policy.trustURI);uri(p.statusURL);
  if (uri(p.broker.responseURI).pathname !== "/mcp03/holder/submit") throw Error("Invalid installed transfer endpoint");
  if (typeof p.broker.key !== "string" || !/^-----BEGIN PUBLIC KEY-----\r?\n/.test(p.broker.key))
    throw Error("Public request broker key required");
  const broker = createPublicKey(p.broker.key);
  if (broker.asymmetricKeyType !== "rsa" || broker.asymmetricKeyDetails.modulusLength < 3072)
    throw Error("Strong request broker key required");
  const root = publicKey(p.anchor.key);
  if (broker.export({format:"der",type:"spki"}).equals(root.export({format:"der",type:"spki"})))
    throw Error("Request and issuer keys must be separate");
  return p;
}

// A fixed URL, bounded response and wall-clock deadline. No redirects, proxy,
// cookies, application bearer token or bearer token in a URL are supported.
export function exchange(url, {method="GET",headers={},body="",max=1<<20}={}) {
  uri(url);
  return new Promise((resolve,reject) => {
    const request = https.request(url,{method,headers,agent:false}, response => {
      const chunks=[];let bytes=0;
      response.on("data",b => {bytes+=b.length;if(bytes>max){request.destroy(Error("Bounded transfer failed"));return;}chunks.push(b);});
      response.on("error",()=>{clearTimeout(timer);reject(Error("Transfer outcome unconfirmed; reconcile the original proof"));});
      response.on("end",()=> {
        clearTimeout(timer);
        if(response.statusCode!==200){reject(Error("Transfer outcome unconfirmed; reconcile the original proof"));return;}
        resolve(Buffer.concat(chunks).toString("utf8"));
      });
    });
    const timer=setTimeout(()=>request.destroy(Error("Transfer deadline")),4000);
    request.on("error",()=>{clearTimeout(timer);reject(Error("Transfer outcome unconfirmed; reconcile the original proof"));});
    request.end(body);
  });
}

export async function prepareContext(profile, handoff, credential, transport=exchange) {
  const now=Math.floor(Date.now()/1000);validateProfile(profile,now);
  if (!handoff || !ref(handoff.tenant) || !ref(handoff.transferToken)
    || handoff.holderSubject !== profile.policy.expectedSubject || handoff.credentialDigest !== hex(credential)
    || typeof handoff.context?.signedRequest !== "string" || handoff.context.signedRequest.length > 32768
    || !Number.isSafeInteger(handoff.context.expires) || handoff.context.expires <= now
    || handoff.context.expires > Math.min(now+240,profile.broker.validUntil)) throw Error("Private handoff does not match installed profile");
  const verifier={id:"cvera-"+handoff.tenant,kid:profile.broker.kid,key:profile.broker.key,responseURI:profile.broker.responseURI,allow:true};
  if (!isDeepStrictEqual(verifier,handoff.context.verifier)) throw Error("Incoming handoff cannot install request trust");
  const [trust,status]=await Promise.all([
    transport(profile.policy.trustURI,{headers:{Accept:"application/jwt","Cache-Control":"no-cache"}}),
    transport(profile.statusURL,{headers:{Accept:"application/jwt","Cache-Control":"no-cache"}}),
  ]);
  const compact=s=>typeof s==="string"&&s.length<=1<<20&&/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(s);
  if(!compact(trust)||!compact(status))throw Error("Signed public material required");
  // Only the existing genuine evaluator may authenticate this context. Fetching
  // or constructing it is not verification, consent or successful disclosure.
  return context({anchor:profile.anchor,policy:{...profile.policy,now},credential,
    trustMaterial:{availability:"AVAILABLE",jws:trust},statusMaterial:{availability:"AVAILABLE",jws:status}},
  handoff.context.signedRequest,[verifier],now);
}

// Call only after the offline signer has durably written the exact proof,
// preview and native receipt. On any error retain them and retry this same
// upload; do not generate another proof or authorize a fresh disclosure.
export async function submitSaved(profile,handoff,rawPresentation,rawPreview,receipt,transport=exchange) {
  validateProfile(profile);
  if(!ref(handoff?.transferToken)||!ref(handoff?.context?.transactionRef)
    || handoff.holderSubject!==profile.policy.expectedSubject
    || typeof rawPresentation!=="string"||Buffer.byteLength(rawPresentation)>512<<10
    || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+~[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(rawPresentation)
    || typeof rawPreview!=="string"||Buffer.byteLength(rawPreview)>1<<20)
    throw Error("Saved private upload required");
  if(!Number.isSafeInteger(receipt?.authorizedAt)||receipt.authorizedAt>Math.floor(Date.now()/1000))throw Error("Saved native authorization required");
  // Validate the saved receipt at its original authorization time. A transport
  // retry never asserts fresh consent; the server reconciles the exact upload
  // or applies its current first-submission consent/expiry checks.
  authorizedPreview(rawPreview,receipt,receipt.authorizedAt);
  const preview=JSON.parse(rawPreview);
  const verifier={id:"cvera-"+handoff.tenant,kid:profile.broker.kid,key:profile.broker.key,responseURI:profile.broker.responseURI,allow:true};
  if(!isDeepStrictEqual(preview.context,handoff.context)||!isDeepStrictEqual(verifier,handoff.context.verifier)
    || preview.credentialFingerprint!==handoff.credentialDigest||preview.requestHash!==hex(handoff.context.signedRequest))
    throw Error("Saved native disclosure differs from handoff");
  const body=JSON.stringify({presentation:rawPresentation,preview:rawPreview,receipt});
  if(Buffer.byteLength(body)>2<<20)throw Error("Private upload exceeds bound");
  const raw=await transport(profile.broker.responseURI,{method:"POST",headers:{"Content-Type":"application/json",Authorization:"Bearer "+handoff.transferToken},body,max:8192});
  let result;try{result=JSON.parse(raw);}catch{throw Error("Transfer outcome unconfirmed; reconcile the original proof");}
  if(!exact(result,"presentationRef,status")||!ref(result.presentationRef)||result.status!=="SUBMITTED")
    throw Error("Transfer outcome unconfirmed; reconcile the original proof");
  return result;
}
