#!/usr/bin/env node
// Inspect only the explicitly supplied synthetic export; never scan personal files.
import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { State, verify } from "../stage4d/verify.mjs";
import { safeRead } from "./vault.mjs";
try {
  const [directory, received, binary] = process.argv.slice(2);
  const expected = fs.readFileSync(
      path.join(directory, "expected-credential.sd-jwt"),
    ),
    actual = fs.readFileSync(received);
  const fingerprint = createHash("sha256").update(actual).digest("hex");
  if (!actual.equals(expected))
    throw Error("Received artifact does not match exact expected bytes");
  const packet = JSON.parse(
    safeRead(path.join(directory, "holder/active-trust.json")),
  );
  packet.credential = actual.toString("utf8");
  packet.policy.now = Math.floor(Date.now() / 1000);
  const js = await verify(packet, new State());
  const go = JSON.parse(
    execFileSync(binary, [], {
      input: JSON.stringify({ inputs: [packet] }),
      encoding: "utf8",
    }),
  )[0];
  if (JSON.stringify(go) !== JSON.stringify(js)) {
    const canonical = (x) =>
      x && typeof x === "object"
        ? Array.isArray(x)
          ? x.map(canonical)
          : Object.fromEntries(
              Object.keys(x)
                .sort()
                .map((k) => [k, canonical(x[k])]),
            )
        : x;
    if (JSON.stringify(canonical(go)) !== JSON.stringify(canonical(js)))
      throw Error("Independent verifier outcomes disagree");
  }
  if (js.credential.cryptographicIntegrity !== "VALID")
    throw Error("Received signed credential cryptographic integrity failed");
  console.log(
    JSON.stringify(
      {
        observedAt: new Date().toISOString(),
        synthetic: true,
        receivedByteIntegrity: "PASS",
        credentialSHA256: fingerprint,
        independentGoJSAgreement: true,
        cryptographicIntegrity: js.credential.cryptographicIntegrity,
        temporalValidity: js.credential.temporalValidity,
        currentStatus: js.credential.credentialStatus,
        authority: js.credential.issuerAuthority,
        overall: js.overall,
        notice:
          "Byte integrity and signature checks do not establish current complete trust or holder possession.",
      },
      null,
      2,
    ),
  );
} catch {
  console.error("Physical export verification failed. No acceptance receipt.");
  process.exitCode = 1;
}
