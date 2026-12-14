// Private MCP-03 context binding around the existing holder workflow. This
// module neither verifies credentials nor installs roots, keys, time or policy.
import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";

const hex = value => createHash("sha256").update(value).digest("hex");
const hash = value => createHash("sha256").update(value).digest("base64url");
const ref = value => typeof value === "string" && /^[A-Za-z0-9_-]{43}$/.test(value);
const exact = (value, keys) => value && typeof value === "object" && !Array.isArray(value)
  && Object.keys(value).sort().join() === keys.split(",").sort().join();
const policy = "Full credential to Cvera for verification; technical checks to the AI client; authorized role context in the recipient's private receipt.";

// authenticatedPreview must come from previewRetained using the holder's
// locally installed policy/keys and existing genuine evaluator. An incoming
// handoff can never replace the trusted local context passed as c.
export function enrichPreview(handoff, c, authenticatedPreview) {
  if (!exact(handoff, "contract,context,tenant,transferToken,credentialDigest,holderSubject")
    || handoff.contract !== "cvera.mcp03.presentation-access.v1"
    || !ref(handoff.tenant) || !ref(handoff.transferToken)
    || !exact(handoff.context, "transactionRef,purpose,recipient,aiClient,disclosurePolicy,expires,signedRequest,verifier"))
    throw Error("Invalid private handoff");
  const h = handoff.context;
  if (!ref(h.transactionRef) || h.purpose !== "CONSENTED_ROLE_VERIFICATION" || h.disclosurePolicy !== policy
    || typeof h.recipient !== "string" || !h.recipient || Buffer.byteLength(h.recipient) > 256
    || typeof h.aiClient !== "string" || !h.aiClient || Buffer.byteLength(h.aiClient) > 256
    || c.input.request !== h.signedRequest || c.packet.policy.expectedSubject !== handoff.holderSubject
    || handoff.credentialDigest !== hex(c.input.base.credential)
    || authenticatedPreview.requestHash !== hash(c.input.request)
    || authenticatedPreview.credentialFingerprint !== hash(c.input.base.credential)
    || !ref(authenticatedPreview.id)
    || authenticatedPreview.expires !== h.expires
    || authenticatedPreview.verifier !== "cvera-" + handoff.tenant
    || !c.input.verifiers.some(v => isDeepStrictEqual(v, h.verifier)))
    throw Error("Handoff differs from authenticated local context");
  const m = JSON.parse(Buffer.from(c.input.request.split(".")[1], "base64url"));
  const commitment = createHash("sha256").update("cvera.mcp03.context.v1|" + [
    h.transactionRef, handoff.tenant, h.purpose, h.recipient, h.aiClient, h.disclosurePolicy,
  ].map(hex).join("|")).digest("base64url");
  if (m.state !== commitment || m.exp !== h.expires || m.client_id !== authenticatedPreview.verifier)
    throw Error("Disclosure context is not bound to the authenticated request");
  // The full context is visible in the established native plain-text preview;
  // its exact bytes are then bound by the existing human-interaction receipt.
  // Transfer capabilities and raw keys are deliberately absent from the preview.
  // The independent engine uses base64url hashes; the native interaction
  // receipt uses hexadecimal. Adapt the view, preserving the engine's ticket
  // and contract. A release must revalidate this view against a fresh engine
  // preview before confirming that original engine ticket.
  return { ...authenticatedPreview,
    id: Buffer.from(authenticatedPreview.id, "base64url").toString("hex"),
    credentialFingerprint: hex(c.input.base.credential),
    requestHash: hex(c.input.request), context: h };
}
