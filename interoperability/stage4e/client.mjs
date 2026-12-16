import { createPublicKey, randomBytes } from "node:crypto";
import { decodeJwt, SignJWT } from "jose";
import {
  authorize,
  present,
  verify as verifyPresentation,
  Store,
  hash,
  dcql,
} from "../stage4c/verify.mjs";
import {
  State,
  verify as verifyTrust,
  bindEvaluator,
} from "../stage4d/verify.mjs";
import { privateWrite, safeRead } from "./vault.mjs";
export const MEDIA = "application/dc+sd-jwt";
export function credential(raw) {
  if (
    typeof raw !== "string" ||
    raw.length > 1048576 ||
    !/^[-_A-Za-z0-9]+\.[-_A-Za-z0-9]+\.[-_A-Za-z0-9]+~$/.test(raw)
  )
    throw Error("Unsupported fully disclosed credential");
  return raw;
}
export function context(packet, request, verifiers, now) {
  const input = structuredClone(packet);
  input.policy.now = now;
  return {
    packet: input,
    input: {
      base: {
        credential: credential(input.credential),
        policy: { now, expectedSubject: input.policy.expectedSubject },
      },
      request,
      verifiers,
      allowFullDisclosure: true,
    },
  };
}
export async function acceptCredential(
  path,
  raw,
  key,
  packet,
  state = new State(),
) {
  credential(raw);
  if (raw !== packet.credential) throw Error("Credential mismatch");
  const r = await verifyTrust(packet, state);
  if (!r.credential.eligibleWithoutHolder)
    throw Error("Credential acceptance checks failed");
  const j = decodeJwt(raw.slice(0, -1)).cnf?.jwk,
    a = createPublicKey(key).export({ format: "jwk" });
  if (!j || j.n !== a.n || j.e !== a.e) throw Error("Holder key mismatch");
  privateWrite(path, raw);
  return r;
}
export function exportCredential(source, target) {
  const raw = credential(safeRead(source));
  privateWrite(target, raw);
  return { mediaType: MEDIA, fingerprint: hash(raw), keyIncluded: false };
}
export async function preview(c, state, evaluateCredential = bindEvaluator(c.packet, state)) {
  const result = await authorize(c.input, evaluateCredential);
  if (
    result.verifierAuthentication !== "AUTHENTICATED" ||
    result.disclosureAuthorization !== "AUTHORIZED" ||
    !result.credential.eligibleWithoutHolder
  )
    throw Error("Request or credential checks prevent disclosure");
  const m = decodeJwt(c.input.request),
    claims = decodeJwt(c.input.base.credential.slice(0, -1));
  return {
    // Application preview digests are canonical hex; retain the protocol
    // helper/preimage and explicitly re-encode its original SHA-256 bytes.
    id: Buffer.from(hash(
      JSON.stringify([
        hash(c.input.request),
        hash(c.input.base.credential),
        m.client_id,
        m.dcql_query,
        m.exp,
      ]),
    ), "base64url").toString("hex"),
    verifier: m.client_id,
    expires: m.exp,
    credentialFingerprint: Buffer.from(hash(c.input.base.credential), "base64url").toString("hex"),
    claims,
    scope:
      "Entire signed employment credential, including subject and technical identifiers. No selective disclosure.",
    requestHash: Buffer.from(hash(c.input.request), "base64url").toString("hex"),
  };
}
// Tickets are trusted holder-local state. Neither caller-provided claims nor old
// consent can replace a fresh preview and an explicit confirmation of its ID.
export async function release(c, state, key, ticket, confirmedID, evaluateCredential = bindEvaluator(c.packet, state)) {
  const current = await preview(c, state, evaluateCredential);
  if (!ticket || ticket.id !== current.id || confirmedID !== current.id)
    throw Error("Preview changed; authorize again");
  const i = {
    ...c.input,
    consent: {
      granted: true,
      expires: Math.min(current.expires, c.input.base.policy.now + 120),
      requestHash: hash(c.input.request),
      credentialHash: hash(c.input.base.credential),
    },
  };
  return present(i, key, evaluateCredential);
}
export function transaction(request) {
  const m = decodeJwt(request);
  return {
    verifier: m.client_id,
    nonce: m.nonce,
    requestHash: hash(request),
    expires: m.exp,
  };
}
export async function evaluate(
  c,
  presentation,
  state = new State(),
  replay = new Store(),
  evaluateCredential = bindEvaluator(c.packet, state),
) {
  return verifyPresentation(
    { ...c.input, presentation, transaction: transaction(c.input.request) },
    replay,
    evaluateCredential,
  );
}
export async function request(verifier, key, now) {
  return new SignJWT({
    iss: verifier.id,
    client_id: verifier.id,
    aud: "https://self-issued.me/v2",
    iat: now,
    exp: now + 240,
    response_type: "vp_token",
    response_mode: "direct_post",
    response_uri: verifier.responseURI,
    nonce: randomBytes(24).toString("base64url"),
    state: randomBytes(24).toString("base64url"),
    dcql_query: dcql(),
  })
    .setProtectedHeader({
      alg: "RS256",
      typ: "oauth-authz-req+jwt",
      kid: verifier.kid,
    })
    .sign(key);
}
