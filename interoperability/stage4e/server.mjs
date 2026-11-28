// Synthetic, loopback-only adapter. Not a production service or trust registry.
import { createServer } from "node:http";
import { randomBytes } from "node:crypto";
import { decodeJwt } from "jose";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { unlock, safeRead, privateWrite } from "./vault.mjs";
import { context, preview, release, evaluate } from "./client.mjs";
import { State } from "../stage4d/verify.mjs";
import { Store, hash } from "../stage4c/verify.mjs";
import { report } from "./report.mjs";
export async function serve({
  directory,
  vault,
  passphrase,
  origin = "http://localhost:8081",
  port = 0,
  clock = () => Math.floor(Date.now() / 1000),
}) {
  if (!/^http:\/\/(localhost|127\.0\.0\.1):\d+$/.test(origin))
    throw Error("Loopback UI origin required");
  const key = unlock(vault, passphrase),
    tokens = Object.fromEntries(
      ["holder", "verifier-a", "verifier-b"].map((x) => [
        x,
        randomBytes(32).toString("base64url"),
      ]),
    );
  const credential = safeRead(join(directory, "retained.sd-jwt")),
    verifiers = JSON.parse(safeRead(join(directory, "verifiers.json")));
  const requests = Object.fromEntries(
    verifiers.map((v) => [
      v.id,
      safeRead(join(directory, v.id + ".request.jwt")),
    ]),
  );
  const state = new State(),
    replays = new Store();
  let ticket = null;
  const packet = () => {
    const p = JSON.parse(safeRead(join(directory, "active-trust.json")));
    if (
      p.credential !== credential ||
      p.anchor.synthetic !== true ||
      p.policy.allowSynthetic !== true
    )
      throw Error("Synthetic context required");
    return p;
  };
  const make = (raw) => {
    const p = packet();
    return context(p, raw, verifiers, clock());
  };
  const server = createServer(async (req, res) => {
    const end = (n, data) => {
      res.writeHead(n, {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": "default-src 'none'",
        ...(req.headers.origin === origin
          ? { "Access-Control-Allow-Origin": origin, Vary: "Origin" }
          : {}),
      });
      res.end(JSON.stringify(data));
    };
    if (
      req.url?.includes("?") ||
      req.headers.host !== `127.0.0.1:${server.address().port}` ||
      (req.headers.origin && req.headers.origin !== origin)
    )
      return end(403, { error: "Local access denied" });
    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        "Access-Control-Allow-Origin": origin,
        "Access-Control-Allow-Headers": "Authorization, Content-Type",
        "Access-Control-Allow-Methods": "GET, POST",
        Vary: "Origin",
      });
      return res.end();
    }
    const role = Object.keys(tokens).find(
      (r) => req.headers.authorization === `Bearer ${tokens[r]}`,
    );
    if (!role) return end(401, { error: "Local capability required" });
    try {
      let body = {};
      if (req.method === "POST") {
        if (req.headers["content-type"] !== "application/json")
          throw Error("JSON required");
        let raw = "";
        for await (const chunk of req) {
          raw += chunk;
          if (raw.length > 2 << 20) throw Error("Input too large");
        }
        body = JSON.parse(raw);
      }
      if (
        req.method === "GET" &&
        req.url === "/credential" &&
        role === "holder"
      )
        return end(200, {
          credential,
          mediaType: "application/dc+sd-jwt",
          claims: decodeJwt(credential.slice(0, -1)),
          fingerprint: hash(credential),
          notice:
            "Credential issued. Issuance alone is not a current verification determination.",
        });
      if (req.method === "GET" && req.url === "/requests" && role === "holder")
        return end(
          200,
          Object.entries(requests).map(([id, request]) => ({ id, request })),
        );
      if (
        req.method === "POST" &&
        req.url === "/preview" &&
        role === "holder"
      ) {
        ticket = null;
        const c = make(body.request);
        ticket = { ...(await preview(c, state)), request: body.request };
        return end(200, ticket);
      }
      if (req.method === "POST" && req.url === "/cancel" && role === "holder") {
        ticket = null;
        return end(200, { cancelled: true });
      }
      if (
        req.method === "POST" &&
        req.url === "/present" &&
        role === "holder"
      ) {
        const t = ticket;
        ticket = null;
        if (!t || body.id !== t.id) throw Error("New preview required");
        const raw = await release(make(t.request), state, key, t, body.id);
        return end(200, {
          presentation: raw,
          recipient: t.verifier,
          notice:
            "Deliver only to this verifier. A presentation is distinct from your retained credential.",
        });
      }
      if (req.method === "POST" && req.url === "/verify" && role !== "holder") {
        const c = make(requests[role]);
        const r = await evaluate(c, body.presentation, state, replays);
        return end(200, report(r));
      }
      return end(403, {
        error: "This capability cannot perform that operation",
      });
    } catch {
      return end(400, {
        error:
          "Operation could not be completed. Obtain a new preview or reconcile the result before retrying.",
      });
    }
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", resolve);
  });
  return { server, url: `http://127.0.0.1:${server.address().port}`, tokens };
}
if (process.argv[1]?.endsWith("/server.mjs")) {
  try {
    const [directory, vault, access] = process.argv.slice(2);
    const x = await serve({
      directory,
      vault,
      passphrase: readFileSync(0, "utf8").replace(/\r?\n$/, ""),
      origin: process.env.CVERA_LOCAL_UI_ORIGIN || "http://localhost:8081",
      port: Number(process.env.CVERA_LOCAL_PORT || 0),
    });
    privateWrite(access, JSON.stringify({ url: x.url, tokens: x.tokens }));
    console.log(
      "Synthetic loopback adapter ready. Local capabilities are in the private access file. No tokens are logged.",
    );
  } catch {
    console.error("Local adapter startup failed");
    process.exitCode = 1;
  }
}
