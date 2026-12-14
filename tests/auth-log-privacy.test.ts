import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import ts from "typescript";

// Non-secret sentinels and in-memory transports only. Execute the actual
// provider methods, substituting hook/storage/platform boundaries; no real
// credential, browser session, network or OS credential store is used.
const authPath = "apps/evt-ui-expo/src/auth/AuthContext.tsx";
const source = readFileSync(authPath, "utf8");
const compile = (text: string, jsx = false) => ts.transpileModule(text, {
  compilerOptions: { module: ts.ModuleKind.CommonJS, esModuleInterop: true, jsx: ts.JsxEmit.React, target: ts.ScriptTarget.ES2022 },
}).outputText;
const subject = "11111111-1111-4111-8111-111111111111";
const pair = (rotated = false) => ({ access_token: "NONSECRET_ACCESS_FIXTURE", refresh_token: rotated ? "NONSECRET_ROTATED_FIXTURE" : "NONSECRET_REFRESH_FIXTURE", user: { id: subject, role: "requestor" } });
const response = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
function harness(platform: "ios" | "web", mode = "success") {
  const stored = new Map<string, string>(), calls: {url: string; init?: RequestInit}[] = [], logs: unknown[][] = [], updates: unknown[] = [];
  const React = { createContext: () => ({ Provider: "Provider" }), createElement: (_type: unknown, props: unknown) => ({ props }),
    useCallback: (fn: unknown) => fn, useMemo: (fn: () => unknown) => fn(), useEffect: () => {}, useRef: (value: unknown) => ({ current: value }),
    useState: (value: unknown) => [value, (next: unknown) => updates.push(next)], useContext: () => null };
  const fetcher = async (input: string | URL, init?: RequestInit) => {
    const url = String(input); calls.push({url, init});
    if (url.includes("/self-service/login/") && init?.method === "GET") return response({type: platform === "web" ? "browser" : "api", ui: {
      action: "https://auth.cvera.app/self-service/login?flow=nonsecret-fixture", method: "POST", nodes: mode === "missing-csrf" ? [] : [{attributes:{name:"csrf_token",value:"NONSECRET_CSRF_FIXTURE"}}],
    }});
    if (url.includes("/self-service/login?")) return mode === "rejected" ? response({ui:{messages:[{text:"Sign-in rejected"}]},fixture:"NONSECRET_PRIVATE_RESPONSE"},400) : response({session_token:"NONSECRET_SESSION_FIXTURE"});
    if (url.endsWith("/sessions/whoami")) return response({identity:{id:subject}});
    if (url.endsWith("/auth/exchange") || url.endsWith("/auth/web/exchange")) return response(pair());
    if (url.endsWith("/auth/refresh")) return mode === "expired" ? response({fixture:"NONSECRET_PRIVATE_RESPONSE"},401) : response(pair(true));
    if (url.endsWith("/auth/logout")) return response({ok:true});
    if (url.endsWith("/self-service/logout/browser")) return response({logout_url:"https://auth.cvera.app/self-service/logout?token=nonsecret-fixture"});
    if (url.includes("/self-service/logout?")) return response({ok:true});
    throw Error("Unexpected synthetic transport route");
  };
  const native = {getItemAsync: async (k:string)=>stored.get(k)??null,setItemAsync:async(k:string,v:string)=>{stored.set(k,v);},deleteItemAsync:async(k:string)=>{stored.delete(k);}};
  const localStorage = {getItem:(k:string)=>stored.get(k)??null,setItem:(k:string,v:string)=>{stored.set(k,v);},removeItem:(k:string)=>{stored.delete(k);}};
  const types = {exports:{}};
  new Function("require","module","exports",compile(readFileSync("apps/evt-ui-expo/src/auth/types.ts","utf8")))(()=>{throw Error("Unexpected runtime type dependency")},types,types.exports);
  const kratosTypes = {exports:{}};
  new Function("require","module","exports",compile(readFileSync("apps/evt-ui-expo/src/auth/kratosTypes.ts","utf8")))(()=>{throw Error("Unexpected runtime type dependency")},kratosTypes,kratosTypes.exports);
  const module = {exports:{} as {AuthProvider:(props:{children:null})=>{props:{value:any}}}};
  new Function("require","module","exports","fetch","localStorage","window","console",compile(source,true))((name:string)=>{
    if(name==="react") return React;
    if(name==="react-native") return {Platform:{OS:platform}};
    if(name==="expo-secure-store") return native;
    if(name==="./types") return types.exports;
    if(name==="./kratosTypes") return kratosTypes.exports;
    if(name==="./mcpReturn") {
      const helper={exports:{}};
      new Function("module","exports",compile(readFileSync("apps/evt-ui-expo/src/auth/mcpReturn.ts","utf8")))(helper,helper.exports);
      return helper.exports;
    }
    throw Error("Unexpected provider dependency");
  },module,module.exports,fetcher,localStorage,{location:{pathname:"/"}},new Proxy({}, {get:()=> (...args:unknown[])=>logs.push(args)}));
  const value = module.exports.AuthProvider({children:null}).props.value;
  return {value,stored,calls,logs,updates};
}

test("authentication surfaces do not expose browser/device console sinks", () => {
  for (const file of [authPath,"apps/evt-ui-expo/screens/LoginScreen.tsx","apps/evt-ui-expo/screens/RegisterScreen.tsx"]) {
    const tree = ts.createSourceFile(file,readFileSync(file,"utf8"),ts.ScriptTarget.Latest,true,ts.ScriptKind.TSX);
    const found:number[]=[];
    const visit=(node:ts.Node)=>{if(ts.isIdentifier(node)&&node.text==="console")found.push(tree.getLineAndCharacterOfPosition(node.getStart()).line+1);ts.forEachChild(node,visit);};visit(tree);
    assert.deepEqual(found,[],`Auth diagnostics must not expose credentials or identity/flow payloads: ${file}`);
  }
});
test("native login, retained-session check, token renewal and logout keep secrets out of diagnostics", async () => {
  const h=harness("ios");
  await h.value.login(" Holder@Example.invalid ","NONSECRET_PASSWORD_FIXTURE");
  const submit=h.calls.find(x=>x.url.includes("/self-service/login?"))!;
  assert.equal(JSON.parse(String(submit.init?.body)).identifier,"holder@example.invalid");
  assert.equal(submit.init?.credentials,"omit");
  assert.equal(await h.value.hasStoredSession(),true);
  assert.equal((await h.value.refresh()).ok,true);
  assert.equal(h.stored.get("cvera_refresh_token_v1"),"NONSECRET_ROTATED_FIXTURE");
  await h.value.logout();assert.equal(h.stored.size,0);
  assert.ok(h.updates.includes("authenticated")&&h.updates.includes("unauthenticated"));
  assert.equal(h.logs.length,0);
});
test("browser login preserves CSRF, cookie authentication and app-token exchange without diagnostic disclosure", async () => {
  const h=harness("web");await h.value.login("holder@example.invalid","NONSECRET_PASSWORD_FIXTURE");
  const submit=h.calls.find(x=>x.url.includes("/self-service/login?"))!;
  assert.equal(submit.init?.credentials,"include");
  assert.equal(JSON.parse(String(submit.init?.body)).csrf_token,"NONSECRET_CSRF_FIXTURE");
  assert.ok(h.calls.some(x=>x.url.endsWith("/sessions/whoami")));
  assert.ok(h.calls.some(x=>x.url.endsWith("/auth/web/exchange")));
  assert.equal(h.stored.get("cvera_refresh_token_v1"),"NONSECRET_REFRESH_FIXTURE");
  await h.value.logout();assert.equal(h.stored.size,0);assert.equal(h.logs.length,0);
});
test("missing browser CSRF fails before credential submission and never logs a flow payload", async () => {
  const h=harness("web","missing-csrf");
  await assert.rejects(()=>h.value.login("holder@example.invalid","NONSECRET_PASSWORD_FIXTURE"));
  assert.equal(h.calls.length,1);assert.equal(h.stored.size,0);assert.equal(h.logs.length,0);
});
test("invalid credentials remain rejected without logging the server response or attempted identity", async () => {
  const h=harness("ios","rejected");await assert.rejects(()=>h.value.login("holder@example.invalid","NONSECRET_PASSWORD_FIXTURE"));
  assert.equal(h.stored.size,0);assert.equal(h.logs.length,0);assert.ok(h.updates.includes("unauthenticated"));
});
test("expired refresh token clears local credentials and remains a denial without logging the token", async () => {
  const h=harness("ios","expired");h.stored.set("cvera_refresh_token_v1","NONSECRET_REFRESH_FIXTURE");
  assert.equal((await h.value.refresh()).ok,false);assert.equal(h.stored.size,0);assert.equal(h.logs.length,0);
});
