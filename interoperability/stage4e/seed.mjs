import fs from "node:fs";
// Synthetic issuer session. Holder public key/proof originate in a separate holder process.
import { generateKeyPairSync, createHash } from "node:crypto";
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:http";
import { deflateSync } from "node:zlib";
import { SignJWT, decodeJwt, compactVerify } from "jose";
import assert from "node:assert/strict";
import {
  verify,
  State,
  VCT,
  PROFILE,
  bindEvaluator,
} from "../stage4d/verify.mjs";
import { publish, receive, acquire } from "../stage4d/distribution.mjs";
import { issueBound, Store, present, dcql, hash } from "../stage4c/verify.mjs";
const pair = () => generateKeyPairSync("rsa", { modulusLength: 3072 });
const root = pair(),
  issuer = pair(),
  statusSigner = pair(),
  verifierA = pair(),
  verifierB = pair(),
  wrong = pair();
const jwk = (k, kid) => ({
  ...k.publicKey.export({ format: "jwk" }),
  kid,
  alg: "RS256",
  use: "sig",
  key_ops: ["verify"],
});
const sign = (m, k, typ, kid) =>
  new SignJWT(m)
    .setProtectedHeader({ alg: "RS256", typ, kid })
    .sign(k.privateKey);
const base = JSON.parse(
  readFileSync(new URL("../stage4b/fixtures/vectors.json", import.meta.url)),
).find((x) => x.name === "fresh").input;
const now = JSON.parse(readFileSync(process.argv[5], "utf8")).now,
  trustURI = "https://trust.synthetic.example.invalid/bundles/employment",
  listURI = "https://status.synthetic.example.invalid/lists/cohort-a";
const claims = decodeJwt(base.credential.slice(0, -1));
claims.iat = now - 60;
claims.nbf = now - 60;
claims.exp = now + 3600;
claims.status = { status_list: { idx: 37, uri: listURI } };
claims.credential_spki_sha256 = createHash("sha256")
  .update(issuer.publicKey.export({ format: "der", type: "spki" }))
  .digest("hex");
const holderJWK = JSON.parse(readFileSync(process.argv[2], "utf8")),
  nonce = "issuer-stage4d-00000000000000000001";
const proof = readFileSync(process.argv[3], "utf8").trim();
const attestation = await sign(
  {
    synthetic: true,
    claimHash: hash(JSON.stringify(claims)),
    iat: now,
    scope: "employment.role",
  },
  issuer,
  "cvera-synthetic-attestation+jwt",
  "credential",
);
const authenticatedAttestation = await compactVerify(
  attestation,
  issuer.publicKey,
  { algorithms: ["RS256"] },
);
if (
  JSON.parse(new TextDecoder().decode(authenticatedAttestation.payload))
    .claimHash !== hash(JSON.stringify(claims))
)
  throw Error("Synthetic attestation binding mismatch");
let issuances = 0;
const credential = await issueBound(
  claims,
  holderJWK,
  proof,
  { issuer: claims.iss, nonce, now, expires: now + 120 },
  new Store(),
  async (c) => {
    issuances++;
    return (await sign(c, issuer, "dc+sd-jwt", "credential")) + "~";
  },
);
const anchor = {
  issuer: "https://trust.synthetic.example.invalid",
  kid: "root",
  key: jwk(root, "root"),
  synthetic: true,
};
const policy = {
  now,
  expectedSubject: claims.sub,
  issuer: claims.iss,
  trustURI,
  allowSynthetic: true,
  authorityMode: "CURRENT",
  minTrustVersion: 0,
  minStatusVersion: 0,
};
const grant = {
  employer_id: claims.employment.employer_id,
  claim_type: claims.claim_type,
  policy: claims.verification_policy,
  from: now - 1000,
  until: now + 5000,
  decision: "AUTHORIZED",
};
const manifest = {
  iss: anchor.issuer,
  sub: trustURI,
  iat: now,
  exp: now + 3600,
  version: 1,
  synthetic: true,
  profile: PROFILE,
  credential_issuer: claims.iss,
  vct: VCT,
  keys: [
    { jwk: jwk(issuer, "credential"), from: now - 1000, until: now + 5000 },
  ],
  authority: [grant],
  status: {
    issuer: "https://status.synthetic.example.invalid",
    uri: listURI,
    purpose: "revocation",
    jwk: jwk(statusSigner, "status"),
  },
};
const list = Buffer.alloc(16384);
const statusClaims = {
  iss: manifest.status.issuer,
  sub: listURI,
  iat: now,
  exp: now + 3600,
  ttl: 900,
  cvera_version: 1,
  synthetic: true,
  cvera_vct: VCT,
  cvera_credential_issuer: claims.iss,
  status_list: {
    bits: 1,
    lst: deflateSync(list, { level: 9 }).toString("base64url"),
  },
};
const trustJWS = (m) => sign(m, root, "cvera-trust-material+jwt", "root"),
  statusJWS = (s) => sign(s, statusSigner, "statuslist+jwt", "status");
const canonical = {
  credential,
  anchor,
  policy,
  trustMaterial: { availability: "AVAILABLE", jws: await trustJWS(manifest) },
  statusMaterial: {
    availability: "AVAILABLE",
    jws: await statusJWS(statusClaims),
  },
};

const directory = process.argv[4];
fs.mkdirSync(directory, { mode: 0o700, recursive: true });
const put = (n, d) =>
  fs.writeFileSync(
    join(directory, n),
    typeof d === "string" ? d : JSON.stringify(d),
    { flag: "wx", mode: 0o600 },
  );
put("credential.sd-jwt", credential);
put("trust.json", canonical);
const verifiers = [];
for (const [id, k] of [
  ["verifier-a", verifierA],
  ["verifier-b", verifierB],
]) {
  const v = {
    id,
    kid: id,
    key: k.publicKey.export({ format: "pem", type: "spki" }),
    responseURI: "https://" + id + ".synthetic.example.invalid/response",
    allow: true,
  };
  verifiers.push(v);
  const { request } = await import("./client.mjs");
  put(id + ".request.jwt", await request(v, k.privateKey, now));
}
put("verifiers.json", verifiers);
list[37 >> 3] |= 1 << (37 % 8);
statusClaims.cvera_version = 2;
statusClaims.status_list.lst = deflateSync(list, { level: 9 }).toString(
  "base64url",
);
put("revoked.json", {
  ...canonical,
  statusMaterial: {
    availability: "AVAILABLE",
    jws: await statusJWS(statusClaims),
  },
});
put("issuance.json", {
  syntheticAttestations: 1,
  issuanceCalls: issuances,
  credentialFingerprint: hash(credential),
  holderProofVerified: true,
  attestationFingerprint: hash(attestation),
});
console.log(
  JSON.stringify({ syntheticAttestations: 1, issuanceCalls: issuances }),
);
