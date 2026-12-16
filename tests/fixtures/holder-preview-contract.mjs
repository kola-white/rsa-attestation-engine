// Synthetic boundary fixture. No genuine authority or human consent is asserted.
import fs from "node:fs";
import { generateKeyPairSync, createPublicKey } from "node:crypto";
import { SignJWT } from "jose";
import { context, preview, request } from "../../interoperability/stage4e/client.mjs";
import { present, hash } from "../../interoperability/stage4c/verify.mjs";
import { authorizedPreview } from "../../interoperability/stage4f/holder-consent.mjs";
import { createHash } from "node:crypto";

export async function actualPreview(now = Math.floor(Date.now() / 1000)) {
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 3072 });
  const publicKey = createPublicKey(privateKey);
  const verifier = { id: "verifier.synthetic.invalid", kid: "synthetic-contract",
    key: publicKey.export({ format: "pem", type: "spki" }),
    responseURI: "https://verifier.synthetic.invalid/response", allow: true };
  const credential = await new SignJWT({ sub: "synthetic-holder", synthetic: true,
    cnf: { jwk: publicKey.export({ format: "jwk" }) } })
    .setProtectedHeader({ alg: "RS256" }).sign(privateKey) + "~";
  const signedRequest = await request(verifier, privateKey, now);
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
  return { ticket, credential, signedRequest, protocolPresentation, now };
}

if (process.argv[2] === "--write") {
  const fixture = await actualPreview();
  fs.writeFileSync(process.argv[3], JSON.stringify(fixture.ticket), { mode: 0o600, flag: "wx" });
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
