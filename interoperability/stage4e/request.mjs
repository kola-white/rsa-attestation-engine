#!/usr/bin/env node
// Verifier-owned request creation. Exporting this public record does not grant
// authority: holder/operator must separately pin it and explicitly allow scope.
import fs from "node:fs";
import { createPublicKey } from "node:crypto";
import { createVault, unlock, safeRead, privateWrite } from "./vault.mjs";
import { request } from "./client.mjs";
const [op, vault, record, target] = process.argv.slice(2),
  pass = fs.readFileSync(0, "utf8").replace(/\r?\n$/, "");
try {
  if (op === "init") {
    const id = target;
    if (!/^[a-z0-9-]{1,64}$/.test(id)) throw Error("Invalid verifier ID");
    const key = createVault(vault, pass);
    privateWrite(
      record,
      JSON.stringify({
        id,
        kid: id,
        key: createPublicKey({ key, format: "jwk" }).export({
          format: "pem",
          type: "spki",
        }),
        responseURI: `https://${id}.synthetic.example.invalid/response`,
        allow: false,
      }),
    );
    console.log(
      "Public verifier record created; independent holder approval and key pinning required.",
    );
  } else if (op === "create") {
    const v = JSON.parse(safeRead(record));
    const key = unlock(vault, pass);
    if (createPublicKey(key).export({ format: "pem", type: "spki" }) !== v.key)
      throw Error("Verifier key mismatch");
    privateWrite(target, await request(v, key, Math.floor(Date.now() / 1000)));
    console.log(
      "Signed request written. Deliver only through the agreed file exchange.",
    );
  } else throw Error("Unsupported operation");
} catch {
  console.error("Verifier request operation failed; no success receipt.");
  process.exitCode = 1;
}
