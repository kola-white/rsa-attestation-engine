import assert from "node:assert/strict";
import {test} from "node:test";
import {mcpAuthorizationReturn,queueMCPReturn,consumeMCPReturn} from "../apps/evt-ui-expo/src/auth/mcpReturn";
const target = new URL("https://api.cvera.app/mcp03/oauth/authorize");
target.search = new URLSearchParams({client_id:"c".repeat(43),redirect_uri:"https://synthetic-client.invalid/callback",response_type:"code",state:"s".repeat(32),scope:"cvera:verify cvera:transactions offline_access",resource:"https://api.cvera.app/mcp",code_challenge:"v".repeat(43),code_challenge_method:"S256"}).toString();
function storage(){const data=new Map<string,string>();return {getItem:(k:string)=>data.get(k)??null,setItem:(k:string,v:string)=>{data.set(k,v)},removeItem:(k:string)=>{data.delete(k)},data};}
test("existing login resumes only the pending Cvera authorization, once and within its short lifetime",()=>{
  const s=storage();const now=1800000000000;
  assert.equal(mcpAuthorizationReturn(target.href),target.href);
  assert.equal(queueMCPReturn(new URLSearchParams({return_to:target.href}).toString(),s,now),true);
  assert.equal(consumeMCPReturn(s,now+1000),target.href);
  assert.equal(consumeMCPReturn(s,now+2000),null);
  queueMCPReturn(new URLSearchParams({return_to:target.href}).toString(),s,now);
  assert.equal(consumeMCPReturn(s,now+600000),null);
  assert.equal(s.data.size,0);
});
test("return links cannot redirect to another host/path, inject tokens or bypass the connection protocol",()=>{
  for(const value of ["https://evil.invalid/","https://api.cvera.app.evil.invalid/mcp03/oauth/authorize",target.href.replace("api.cvera.app","user:secret@api.cvera.app"),target.href.replace("/mcp03/oauth/authorize","/v1/requests"),target.href+"#secret",target.href+"&access_token=secret",target.href+"&client_id=other",target.href.replace("S256","plain"),target.href.replace("cvera%3Averify","issuer%3Asign")]) assert.equal(mcpAuthorizationReturn(value),null);
  const s=storage();assert.equal(queueMCPReturn("return_to="+encodeURIComponent(target.href)+"&return_to=https://evil.invalid",s),false);assert.equal(s.data.size,0);
});
test("login navigation tolerates unavailable browser storage without accepting an untrusted destination",()=>{
  const broken={getItem(){throw Error("blocked")},setItem(){throw Error("blocked")},removeItem(){throw Error("blocked")}};
  assert.equal(queueMCPReturn("?return_to="+encodeURIComponent(target.href),broken),false);assert.equal(consumeMCPReturn(broken),null);
});
