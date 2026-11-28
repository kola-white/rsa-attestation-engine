#!/usr/bin/env node
// Create one private, synthetic, independently verified fixture for physical UI.
// No genuine account, credential, API or issuer key operation is performed.
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { randomBytes, randomUUID, createHash } from "node:crypto";
import { decodeJwt } from "jose";
import { State, verify } from "../stage4d/verify.mjs";
const directory = path.resolve(process.argv[2]);
try {
  fs.mkdirSync(directory, { mode: 0o700 });
  const pass = randomBytes(32).toString("base64url");
  const holder = path.join(directory, "holder");
  execFileSync(
    process.execPath,
    [new URL("./demo.mjs", import.meta.url).pathname, holder],
    { input: pass, encoding: "utf8" },
  );
  const packet = JSON.parse(
    fs.readFileSync(path.join(holder, "active-trust.json")),
  );
  const verified = await verify(packet, new State());
  if (!verified.credential.eligibleWithoutHolder)
    throw Error("Synthetic fixture verification failed");
  const claims = decodeJwt(packet.credential.slice(0, -1));
  const fixture = {
    synthetic: true,
    credential: packet.credential,
    fingerprint: createHash("sha256").update(packet.credential).digest("hex"),
    requestId: randomUUID(),
    owner: {
      id: randomUUID(),
      email: "owner.stage4e@example.invalid",
      token: randomBytes(32).toString("base64url"),
    },
    other: {
      id: randomUUID(),
      email: "other.stage4e@example.invalid",
      token: randomBytes(32).toString("base64url"),
    },
    claims: {
      employer: "Synthetic Example Employer",
      job_title: claims.employment.title,
      start_mm_yyyy: "01/2024",
      end_mm_yyyy: "12/2024",
      primary_employment: {
        title: claims.employment.title,
        employer_id: claims.employment.employer_id,
        issuer_name: "Synthetic Example Employer",
      },
    },
  };
  // Phone artifact contains public credential plus test-only local session values.
  // Holder key is separate and remains Mac-local. Temporary fixture keys are not
  // a production holder recovery service. Password is not needed by the phone.
  fs.writeFileSync(
    path.join(directory, "device-fixture.json"),
    JSON.stringify(fixture),
    { mode: 0o600, flag: "wx" },
  );
  fs.writeFileSync(
    path.join(directory, "expected-credential.sd-jwt"),
    packet.credential,
    { mode: 0o600, flag: "wx" },
  );
  const metadata = {
    synthetic: true,
    credentialSHA256: fixture.fingerprint,
    fixtureSHA256: createHash("sha256")
      .update(JSON.stringify(fixture))
      .digest("hex"),
    issuerSessionEnded: true,
    holderPrivateKeyIncludedOnDevice: false,
    verification: verified,
    createdAt: new Date().toISOString(),
  };
  fs.writeFileSync(
    path.join(directory, "preflight.json"),
    JSON.stringify(metadata, null, 2),
    { mode: 0o600, flag: "wx" },
  );
  console.log(
    JSON.stringify({
      directory,
      synthetic: true,
      credentialSHA256: fixture.fingerprint,
      fixtureVerified: true,
      privateKeyIncludedOnDevice: false,
    }),
  );
} catch {
  console.error(
    "Device fixture preparation failed. Existing state must not be overwritten.",
  );
  process.exitCode = 1;
}
