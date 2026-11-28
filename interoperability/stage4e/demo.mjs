#!/usr/bin/env node
// Local synthetic setup only, then terminate issuance. No genuine authority.
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { safeRead } from "./vault.mjs";
try {
  const directory = path.resolve(process.argv[2]),
    pass = fs.readFileSync(0, "utf8").replace(/\r?\n$/, "");
  fs.mkdirSync(directory, { mode: 0o700 });
  const f = (n) => path.join(directory, n),
    cli = new URL("./cli.mjs", import.meta.url).pathname;
  const run = (op, args) =>
    execFileSync(process.execPath, [cli, op, ...args], {
      input: pass,
      encoding: "utf8",
    }).trim();
  const vectors = JSON.parse(
    safeRead(
      new URL("../stage4b/fixtures/vectors.json", import.meta.url).pathname,
    ),
  );
  const jwt = vectors.find((x) => x.name === "fresh").input.credential;
  const issuer = JSON.parse(Buffer.from(jwt.split(".")[1], "base64url")).iss,
    now = Math.floor(Date.now() / 1000);
  fs.writeFileSync(f("holder-public.json"), run("init", [f("holder.vault")]), {
    mode: 0o600,
  });
  fs.writeFileSync(
    f("proof-context.json"),
    JSON.stringify({
      issuer,
      nonce: "issuer-stage4d-00000000000000000001",
      now,
    }),
    { mode: 0o600 },
  );
  fs.writeFileSync(
    f("proof.jwt"),
    run("proof", [f("holder.vault"), f("proof-context.json")]),
    { mode: 0o600 },
  );
  execFileSync(process.execPath, [
    new URL("./seed.mjs", import.meta.url).pathname,
    f("holder-public.json"),
    f("proof.jwt"),
    f("issuance"),
    f("proof-context.json"),
  ]);
  run("import", [
    f("holder.vault"),
    f("retained.sd-jwt"),
    f("issuance/credential.sd-jwt"),
    f("issuance/trust.json"),
  ]);
  for (const [src, dst] of [
    ["trust.json", "active-trust.json"],
    ["verifiers.json", "verifiers.json"],
    ["verifier-a.request.jwt", "verifier-a.request.jwt"],
    ["verifier-b.request.jwt", "verifier-b.request.jwt"],
  ])
    fs.copyFileSync(f("issuance/" + src), f(dst));
  console.log(
    "One synthetic attestation and credential created. Issuer session ended. Holder vault and credential retained privately. Demo verifier requests expire in four minutes; later requests can be created by separately pinned verifier-owned keys.",
  );
} catch {
  console.error(
    "Synthetic setup failed. Do not rerun over existing state; inspect local artifacts.",
  );
  process.exitCode = 1;
}
