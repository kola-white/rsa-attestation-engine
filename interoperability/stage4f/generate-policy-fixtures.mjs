// Synthetic test material exercising the genuine-policy path. No real authority,
// person, attestation or production key is represented. Private keys die here.
import fs from "node:fs";
import { generateKeyPairSync, createHash } from "node:crypto";
import { deflateSync } from "node:zlib";
import { SignJWT, decodeJwt } from "jose";
import { present, dcql, hash } from "../stage4c/verify.mjs";
import { State, bindGenuineEvaluator } from "../stage4d/verify.mjs";

const pair = () => generateKeyPairSync("rsa", { modulusLength: 3072 });
const root = pair(), issuer = pair(), holder = pair(), a = pair(), b = pair();
const sign = (claims, key, typ, kid) => new SignJWT(claims)
  .setProtectedHeader({ alg: "RS256", typ, ...(kid ? { kid } : {}) }).sign(key.privateKey);
const jwk = (key, kid) => ({ ...key.publicKey.export({ format: "jwk" }), kid,
  alg: "RS256", use: "sig", key_ops: ["verify"] });
const original = JSON.parse(fs.readFileSync(new URL("../stage4b/fixtures/vectors.json", import.meta.url)))
  .find(x => x.name === "fresh").input;
const now = process.argv.includes("--live-clock") ? Math.floor(Date.now()/1000) : 1800000000,
  claims = decodeJwt(original.credential.slice(0, -1));
const uri = "https://status.stage4f-test.invalid/list";
claims.iat = claims.nbf = now - 60;
claims.exp = now + 7200;
claims.cnf = { jwk: holder.publicKey.export({ format: "jwk" }) };
claims.status = { status_list: { idx: 37, uri } };
claims.credential_spki_sha256 = createHash("sha256")
  .update(issuer.publicKey.export({ format: "der", type: "spki" })).digest("hex");
const credential = (await sign(claims, issuer, "dc+sd-jwt", "issuer")) + "~";
const anchor = { issuer: "https://root.stage4f-test.invalid", kid: "root", key: jwk(root, "root"), synthetic: false,
  validFrom: now - 1000, validUntil: now + 10000 };
const policy = { now, expectedSubject: claims.sub, issuer: claims.iss,
  trustURI: "https://root.stage4f-test.invalid/trust", allowSynthetic: false,
  authorityMode: "CURRENT", minTrustVersion: 0, minStatusVersion: 0 };
const manifest = { iss: anchor.issuer, sub: policy.trustURI, iat: now, exp: now + 7200,
  version: 1, synthetic: false, profile: "draft-ietf-oauth-sd-jwt-vc-18",
  credential_issuer: claims.iss, vct: claims.vct,
  keys: [{ jwk: jwk(issuer, "issuer"), from: now - 1000, until: now + 10000 }],
  authority: [{ employer_id: claims.employment.employer_id, claim_type: claims.claim_type,
    policy: claims.verification_policy, from: now - 1000, until: now + 10000, decision: "AUTHORIZED" }],
  status: { issuer: anchor.issuer, uri, purpose: "revocation", jwk: jwk(root, "root") } };
const status = async (version, revoked, iat = now) => {
  const bits = Buffer.alloc(16384); if (revoked) bits[4] |= 1 << 5;
  return sign({ iss: anchor.issuer, sub: uri, iat, exp: iat + 7200, ttl: 900,
    cvera_version: version, synthetic: false, cvera_vct: claims.vct, cvera_credential_issuer: claims.iss,
    status_list: { bits: 1, lst: deflateSync(bits).toString("base64url") } }, root, "statuslist+jwt", "root");
};
const packet = { credential, anchor, policy,
  trustMaterial: { availability: "AVAILABLE", jws: await sign(manifest, root, "cvera-trust-material+jwt", "root") },
  statusMaterial: { availability: "AVAILABLE", jws: await status(1, false) } };
const verifiers = [a, b].map((key, n) => ({ id: `verifier-${n}.stage4f-test.invalid`, kid: `v${n}`,
  key: key.publicKey.export({ format: "pem", type: "spki" }),
  responseURI: `https://verifier-${n}.stage4f-test.invalid/response`, allow: true }));
const presentations = [];
for (let n = 0; n < 2; n++) {
  const v = verifiers[n], nonce = `stage4f-test-nonce-${n}-00000000000000000000`;
  const request = await sign({ iss: v.id, client_id: v.id, aud: "https://self-issued.me/v2",
    iat: now, exp: now + 240, response_type: "vp_token", response_mode: "direct_post",
    response_uri: v.responseURI, nonce, state: `stage4f-test-state-${n}-00000000000000000000`,
    dcql_query: dcql() }, n ? b : a, "oauth-authz-req+jwt", v.kid);
  const input = { base: { credential, policy: { now, expectedSubject: claims.sub } }, request,
    verifiers, allowFullDisclosure: true,
    consent: { granted: true, expires: now + 120, credentialHash: hash(credential), requestHash: hash(request) },
    transaction: { verifier: v.id, nonce, requestHash: hash(request), expires: now + 240 } };
  input.presentation = await present(input, holder.privateKey, bindGenuineEvaluator(packet, new State()));
  presentations.push(input);
}
const cases = [];
const core = (name, input, expected) => cases.push({ name, inputs: [input], expected: [expected] });
core("good", packet, { "credential.credentialStatus": "GOOD" });
const invalidWindow = structuredClone(packet); invalidWindow.anchor.validUntil = now + 60;
core("publisher-token-cannot-exceed-configured-key-window", invalidWindow, { trustMaterial: "INVALID" });
const malformedReference = structuredClone(packet);
malformedReference.credential = (await sign({ ...claims, status: "malformed" }, issuer, "dc+sd-jwt", "issuer")) + "~";
core("malformed-status-preserves-claim-binding", malformedReference,
  { "credential.claimBinding": "VALID", "credential.credentialStatus": "INVALID" });
for (const age of [899, 900, 901]) {
  const p = structuredClone(packet);
  p.policy.now += age;
  core(`freshness-${age}`, p, { trustMaterial: age <= 900 ? "VALID" : "STALE" });
}
const revoked = structuredClone(packet);
revoked.statusMaterial.jws = await status(2, true);
core("revoked-signature-remains-valid", revoked,
  { "credential.credentialStatus": "REVOKED", "credential.cryptographicIntegrity": "VALID" });
for (const availability of ["MISSING", "UNAVAILABLE"]) {
  const p = structuredClone(packet); p.statusMaterial = { availability };
  core(`status-${availability}`, p, { "credential.eligibleWithoutHolder": false });
}
const unauthorized = structuredClone(packet), deniedManifest = structuredClone(manifest);
deniedManifest.authority[0].decision = "UNAUTHORIZED";
unauthorized.trustMaterial.jws = await sign(deniedManifest, root, "cvera-trust-material+jwt", "root");
core("unauthorized-authority", unauthorized, { "credential.eligibleWithoutHolder": false });
cases.push({ name: "two-contexts-and-replay", genuine: true, mode: "presentation",
  inputs: [packet, packet, packet], presentations: [...presentations, presentations[0]],
  expected: [{ overall: "ACCEPTED_PRESENTATION" }, { overall: "ACCEPTED_PRESENTATION" },
    { overall: "DENIED", transactionBinding: "REPLAYED" }] });
cases.push({ name: "synthetic-adapter-cannot-select-genuine", mode: "presentation",
  inputs: [packet], presentations: [presentations[0]], expected: [{ overall: "DENIED" }] });
const unbounded = structuredClone(packet);delete unbounded.anchor.validFrom;delete unbounded.anchor.validUntil;
cases.push({ name: "genuine-presentation-requires-bounded-anchor", genuine: true, mode: "presentation",
  inputs: [unbounded], presentations: [presentations[0]], expected: [{ overall: "DENIED" }] });
const stale = structuredClone(packet); stale.statusMaterial.jws = await status(1, false, now - 901);
cases.push({ name: "stale-status-denies-genuine-presentation", genuine: true, mode: "presentation",
  inputs: [stale], presentations: [presentations[0]], expected: [{ overall: "DENIED" }] });
cases.push({ name: "revocation-retained-rollback", inputs: [revoked, packet],
  expected: [{ "credential.credentialStatus": "REVOKED" }, { "credential.credentialStatus": "INVALID" }] });
process.stdout.write(JSON.stringify({ syntheticTestMaterial: true, genuineAuthorityDemonstrated: false,
  unchangedCredential: true, credentialFingerprint: hash(credential), cases }));
