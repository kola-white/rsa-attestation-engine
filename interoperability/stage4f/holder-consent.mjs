// A local human-interaction receipt, not a verifier authorization or a holder
// proof. The existing presentation engine still reauthenticates the request,
// rechecks the current disclosure, and consumes retained authorization state.
import { createHash } from "node:crypto";
const digest = value => createHash("sha256").update(value).digest("hex");
const hex = value => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
export function authorizedPreview(rawPreview, receipt, now = Math.floor(Date.now() / 1000)) {
  if (typeof rawPreview !== "string" || Buffer.byteLength(rawPreview) > (2 << 20) || !Number.isSafeInteger(now))
    throw Error("Invalid local preview");
  const preview = JSON.parse(rawPreview);
  if (!receipt || Object.keys(receipt).sort().join() !== "authorizedAt,decision,previewSHA256,ticketId,version"
    || receipt.version !== 1 || receipt.decision !== "AUTHORIZED"
    || !hex(preview.id) || receipt.ticketId !== preview.id
    || !hex(receipt.previewSHA256) || receipt.previewSHA256 !== digest(rawPreview)
    || !Number.isSafeInteger(receipt.authorizedAt) || receipt.authorizedAt > now || now - receipt.authorizedAt > 120
    || !Number.isSafeInteger(preview.expires) || now >= preview.expires
    || typeof preview.verifier !== "string" || !preview.verifier
    || !hex(preview.credentialFingerprint) || !hex(preview.requestHash)
    || !preview.claims || typeof preview.claims !== "object" || Array.isArray(preview.claims)
    || typeof preview.scope !== "string" || !preview.scope) throw Error("Current explicit authorization required");
  return preview.id;
}
