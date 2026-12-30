// Synthetic sample holder only. No HTTP route, account provisioning, keychain,
// network, genuine credential authorization or production activation is provided.
import fs from "node:fs";
import path from "node:path";
import { createHash, createPublicKey } from "node:crypto";
import { decodeJwt } from "jose";
import { context } from "../stage4e/client.mjs";
import { previewRetained, releaseRetained } from "../stage4e/session.mjs";
import { safeRead, privateWrite } from "../stage4e/vault.mjs";
import { enrichPreview } from "./handoff.mjs";

const profile = "cvera.synthetic-holder-agent.v1";
const hex = v => createHash("sha256").update(v).digest("hex");
const ref = v => typeof v === "string" && /^[A-Za-z0-9_-]{43}$/.test(v);
function admitted(c) {
  if (c?.mode !== "SYNTHETIC_DEMONSTRATION_ONLY"
    || c.packet?.anchor?.synthetic !== true || c.packet?.policy?.allowSynthetic !== true
    || !ref(c.tenant) || typeof c.recipient !== "string" || !c.recipient
    || typeof c.aiClient !== "string" || !c.aiClient
    || !Array.isArray(c.verifiers) || c.verifiers.length !== 1
    || c.verifiers[0].id !== "cvera-" + c.tenant || c.verifiers[0].allow !== true
    || !path.isAbsolute(c.directory) || !c.key || c.key.type !== "private") throw Error("Synthetic holder configuration required");
  for (const uri of [c.packet.anchor.issuer, c.packet.policy.trustURI]) {
    const u = new URL(uri);
    if (u.protocol !== "https:" || !u.hostname.endsWith(".invalid"))
      throw Error("Isolated synthetic trust namespace required");
  }
  const claims = decodeJwt(c.packet.credential.slice(0, -1));
  const publicKey = createPublicKey(c.key).export({ format: "jwk" });
  if (claims.sub !== c.packet.policy.expectedSubject || !claims.cnf?.jwk
    || claims.cnf.jwk.n !== publicKey.n || claims.cnf.jwk.e !== publicKey.e)
    throw Error("Synthetic holder key binding required");
  const s = fs.lstatSync(c.directory);
  if (!s.isDirectory() || s.isSymbolicLink() || s.mode & 0o077)
    throw Error("Private isolated holder directory required");
  return { profile, mode: c.mode, tenant: c.tenant, recipient: c.recipient,
    aiClient: c.aiClient, credentialSHA256: hex(c.packet.credential),
    anchorSHA256: hex(JSON.stringify(c.packet.anchor)),
    policySHA256: hex(JSON.stringify({ ...c.packet.policy, now: 0 })),
    verifierSHA256: hex(JSON.stringify(c.verifiers)) };
}
function privateRead(p, max) {
  if (fs.lstatSync(p).mode & 0o077) throw Error("Private holder artifact required");
  return safeRead(p, max);
}
// Explicit offline setup in an empty private sample directory only. Never a
// received-request hook or recovery reset of an existing holder/vault/state.
export function initializeSyntheticHolder(c) {
  const marker = admitted(c);
  if (fs.readdirSync(c.directory).length) throw Error("Existing holder state cannot be initialized");
  privateWrite(path.join(c.directory, "sample-profile.json"), JSON.stringify(marker));
  privateWrite(path.join(c.directory, "holder-state.json"), JSON.stringify({ inputs: [], requests: [] }));
}
export async function authorizeSyntheticSample(c, handoff, now) {
  const marker = admitted(c);
  if (JSON.stringify(JSON.parse(privateRead(path.join(c.directory, "sample-profile.json"), 8192))) !== JSON.stringify(marker))
    throw Error("Synthetic profile changed; no automatic reinitialization");
  const statePath = path.join(c.directory, "holder-state.json");
  privateRead(statePath, 8 << 20); // Missing/uncertain retained state fails closed.
  if (!Number.isSafeInteger(now) || now <= 0 || handoff?.tenant !== c.tenant
    || handoff.context?.recipient !== c.recipient || handoff.context?.aiClient !== c.aiClient
    || handoff.context.expires <= now || handoff.context.expires > now + 240)
    throw Error("Synthetic request outside pinned policy");
  const trusted = context(c.packet, handoff.context.signedRequest, c.verifiers, now);
  const ticket = await previewRetained(statePath, trusted);
  const enriched = enrichPreview(handoff, trusted, ticket);
  const preview = JSON.stringify(enriched);
  const inputSHA256 = hex(JSON.stringify(handoff));
  const operation = path.join(c.directory, hex(handoff.context.signedRequest) + ".sample-upload.json");
  if (fs.existsSync(operation)) {
    const saved = JSON.parse(privateRead(operation, 1 << 20));
    if (saved.profile !== profile || saved.inputSHA256 !== inputSHA256 || saved.upload.preview !== preview
      || saved.synthetic !== true || saved.humanAuthorizationObtained !== false)
      throw Error("Synthetic operation differs; reconcile original result");
    return saved;
  }
  const presentation = await releaseRetained(statePath, trusted, c.key, ticket, ticket.id);
  const result = { profile, synthetic: true, humanAuthorizationObtained: false,
    inputSHA256, upload: { presentation, preview,
      receipt: { version: 1, decision: "AUTHORIZED", ticketId: ticket.id,
        previewSHA256: hex(preview), authorizedAt: now } } };
  // Retained authorization commits before output. If this write is uncertain,
  // preserve the ledger/lock and reconcile; never regenerate approval blindly.
  privateWrite(operation, JSON.stringify(result));
  return result;
}
