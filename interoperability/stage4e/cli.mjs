#!/usr/bin/env node
// Passphrase only on stdin; never an argument, URL, log or credential artifact.
import fs from "node:fs";
import { createPublicKey } from "node:crypto";
import { SignJWT } from "jose";
import { createVault, unlock, safeRead, privateWrite } from "./vault.mjs";
import {
  acceptCredential,
  exportCredential,
  context,
  preview,
  release,
  evaluate,
  transaction,
} from "./client.mjs";
import { State } from "../stage4d/verify.mjs";
import { verifyRetained } from "./session.mjs";
import { report } from "./report.mjs";
const [op, ...a] = process.argv.slice(2),
  json = (p) => JSON.parse(safeRead(p));
const pass = () => fs.readFileSync(0, "utf8").replace(/\r?\n$/, "");
try {
  let out;
  if (op === "init") out = createVault(a[0], pass());
  else if (op === "proof") {
    const key = unlock(a[0], pass()),
      ctx = json(a[1]);
    out = await new SignJWT({ aud: ctx.issuer, nonce: ctx.nonce, iat: ctx.now })
      .setProtectedHeader({
        alg: "RS256",
        typ: "openid4vci-proof+jwt",
        jwk: createPublicKey(key).export({ format: "jwk" }),
      })
      .sign(key);
  } else if (op === "import")
    out = await acceptCredential(
      a[1],
      safeRead(a[2]),
      unlock(a[0], pass()),
      json(a[3]),
    );
  else if (op === "export") out = exportCredential(a[0], a[1]);
  else if (["preview", "present", "verify"].includes(op)) {
    const conf = json(a[0]);
    const packet = json(conf.packet);
    packet.credential = safeRead(conf.credential);
    const c = context(
      packet,
      safeRead(conf.request),
      json(conf.verifiers),
      conf.now,
    );
    const state = new State();
    if (op === "preview") out = await preview(c, state);
    if (op === "present") {
      const ticket = json(a[1]);
      const raw = await release(c, state, unlock(a[2], pass()), ticket, a[3]);
      privateWrite(a[4], raw);
      out = { presentationWritten: true };
    }
    if (op === "verify")
      out = report(await verifyRetained(conf.state, c, safeRead(a[1])));
  } else throw Error("Unsupported command");
  console.log(typeof out === "string" ? out : JSON.stringify(out));
} catch {
  console.error(
    "Operation failed; no success receipt. Reconcile any existing output file before retrying.",
  );
  process.exitCode = 1;
}
