#!/usr/bin/env node
// Arguments are local file paths/opaque references only. No raw credential,
// capability, token or key is accepted as an argument or printed.
import { installProfile,initializeState,prepareJob,submitJob } from "./holder-install.mjs";
const [op,...args]=process.argv.slice(2);
try{
  let result;
  if(op==="install-profile"&&args.length===2)result=await installProfile(...args);
  else if(op==="initialize-state"&&args.length===4)result=await initializeState(...args);
  else if(op==="prepare"&&args.length===5)result=await prepareJob(...args);
  else if(op==="submit"&&args.length===2)result=await submitJob(...args);
  else throw Error("Unsupported holder transport operation");
  console.log(JSON.stringify(result));
}catch{
  console.error("Holder transfer denied or unconfirmed. Preserve existing profile, state, job, proof and receipt files. Reconcile or retransmit the same saved proof; do not reset state or sign another proof.");
  process.exitCode=1;
}
