// Resume only Cvera's own OAuth authorization page after the existing login.
// This is navigation bookkeeping, not OAuth validation or an authorization grant.
const key = "cvera_mcp03_return_v1";
const origin = "https://api.cvera.app";
const lifetime = 10 * 60 * 1000;
type Store = Pick<Storage, "getItem" | "setItem" | "removeItem">;
export function mcpAuthorizationReturn(value: string): string | null {
  try {
    if (value.length > 16384) return null;
    const u = new URL(value);
    if (u.origin !== origin || u.pathname !== "/mcp03/oauth/authorize" || u.username || u.password || u.hash) return null;
    const allowed = ["client_id", "redirect_uri", "response_type", "state", "scope", "resource", "code_challenge", "code_challenge_method"];
    for (const name of u.searchParams.keys()) if (!allowed.includes(name) || u.searchParams.getAll(name).length !== 1) return null;
    if (u.searchParams.get("resource") !== origin + "/mcp" || u.searchParams.get("response_type") !== "code"
      || u.searchParams.get("code_challenge_method") !== "S256" || !/^[A-Za-z0-9_-]{43}$/.test(u.searchParams.get("client_id") ?? "")
      || !/^[A-Za-z0-9_-]{43}$/.test(u.searchParams.get("code_challenge") ?? "") || (u.searchParams.get("state")?.length ?? 0) < 16) return null;
    const scopes = (u.searchParams.get("scope") ?? "").split(" ");
    if (!scopes.includes("cvera:verify") || scopes.some(s => !["cvera:verify", "cvera:transactions", "offline_access"].includes(s))) return null;
    const callback = new URL(u.searchParams.get("redirect_uri") ?? "");
    if (callback.protocol !== "https:" || callback.username || callback.password || callback.hash || callback.search) return null;
    return u.href;
  } catch { return null; }
}
export function queueMCPReturn(search: string, store: Store, now = Date.now()): boolean {
  try {
    const p = new URLSearchParams(search);
    if (!p.has("return_to")) return false;
    const target = p.getAll("return_to").length === 1 ? mcpAuthorizationReturn(p.get("return_to") ?? "") : null;
    store.removeItem(key);
    if (!target) return false;
    store.setItem(key, JSON.stringify({url:target,expires:now+lifetime}));return true;
  } catch { return false; }
}
export function consumeMCPReturn(store: Store, now = Date.now()): string | null {
  try {
    const raw = store.getItem(key);store.removeItem(key);if (!raw) return null;
    const record = JSON.parse(raw);
    if (!record || Object.keys(record).sort().join() !== "expires,url" || typeof record.url !== "string"
      || !Number.isSafeInteger(record.expires) || record.expires <= now || record.expires > now+lifetime) return null;
    return mcpAuthorizationReturn(record.url);
  } catch { return null; }
}
