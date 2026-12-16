// Synthetic boundary fixture. No genuine authority or human consent is asserted.
import fs from "node:fs";
import { generateKeyPairSync, createPublicKey, createHash } from "node:crypto";
import { SignJWT, decodeJwt } from "jose";
import { context, preview, request } from "../../interoperability/stage4e/client.mjs";
import { present, hash } from "../../interoperability/stage4c/verify.mjs";
import { authorizedPreview } from "../../interoperability/stage4f/holder-consent.mjs";
import { enrichPreview } from "../../interoperability/mcp03/handoff.mjs";

export async function actualPreview(now = Math.floor(Date.now() / 1000), mcp = false) {
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 3072 });
  const publicKey = createPublicKey(privateKey);
  const tenant = "a".repeat(43);
  const verifier = { id: mcp ? "cvera-" + tenant : "verifier.synthetic.invalid", kid: "synthetic-contract",
    key: publicKey.export({ format: "pem", type: "spki" }),
    responseURI: "https://verifier.synthetic.invalid/response", allow: true };
  const credential = await new SignJWT({ sub: "synthetic-holder", synthetic: true,
    cnf: { jwk: publicKey.export({ format: "jwk" }) } })
    .setProtectedHeader({ alg: "RS256" }).sign(privateKey) + "~";
  let signedRequest = await request(verifier, privateKey, now), handoff;
  if (mcp) {
    const h = { transactionRef: "b".repeat(43), purpose: "CONSENTED_ROLE_VERIFICATION",
      recipient: "Synthetic recipient", aiClient: "Synthetic client",
      disclosurePolicy: "Full credential to Cvera for verification; technical checks to the AI client; authorized role context in the recipient's private receipt.",
      expires: now + 240, verifier };
    const hex = value => createHash("sha256").update(value).digest("hex");
    const state = createHash("sha256").update("cvera.mcp03.context.v1|" + [h.transactionRef,
      tenant, h.purpose, h.recipient, h.aiClient, h.disclosurePolicy].map(hex).join("|")).digest("base64url");
    signedRequest = await new SignJWT({ ...decodeJwt(signedRequest), state })
      .setProtectedHeader({ alg: "RS256", typ: "oauth-authz-req+jwt", kid: verifier.kid }).sign(privateKey);
    h.signedRequest = signedRequest;
    handoff = { contract: "cvera.mcp03.presentation-access.v1", context: h, tenant,
      transferToken: "c".repeat(43), credentialDigest: hex(credential), holderSubject: "synthetic-holder" };
  }
  const c = context({ credential, policy: { now, expectedSubject: "synthetic-holder" } },
    signedRequest, [verifier], now);
  // Isolate this serialization boundary; request signatures and disclosure
  // checks are real, while credential authority is explicitly synthetic.
  const evaluate = async (input) => ({ synthetic: true,
    eligibleWithoutHolder: input.credential === credential });
  const ticket = await preview(c, undefined, evaluate);
  const protocolPresentation = await present({ ...c.input, consent: {
    granted: true, expires: now + 120,
    requestHash: hash(signedRequest), credentialHash: hash(credential),
  } }, privateKey, evaluate);
  return { ticket, credential, signedRequest, protocolPresentation, now, c, handoff };
}

if (["--write", "--write-mcp"].includes(process.argv[2])) {
  const mcp = process.argv[2] === "--write-mcp", fixture = await actualPreview(undefined, mcp);
  const ticket = mcp ? enrichPreview(fixture.handoff, fixture.c, fixture.ticket) : fixture.ticket;
  fs.writeFileSync(process.argv[3], JSON.stringify(ticket), { mode: 0o600, flag: "wx" });
}
if (process.argv[2] === "--check-receipt") {
  const raw = fs.readFileSync(process.argv[3], "utf8"), ticket = JSON.parse(raw);
  const now = Math.floor(Date.now() / 1000);
  // Synthetic in-memory receipt only: never a real human-consent record.
  const receipt = { version: 1, decision: "AUTHORIZED", ticketId: ticket.id,
    previewSHA256: createHash("sha256").update(raw).digest("hex"), authorizedAt: now };
  if (authorizedPreview(raw, receipt, now) !== ticket.id) throw Error("Receipt mismatch");
  console.log(JSON.stringify({ syntheticReceiptValidation: true, humanConsentObtained: false }));
}
