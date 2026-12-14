// Holder-local bridge only. No HTTP/MCP tool may call this with an AI token or
// supply a key, roots, policy or an asserted consent flag. It reuses the existing
// genuine evaluator, retained holder replay state and native interaction receipt.
import fs from "node:fs";
import { isDeepStrictEqual } from "node:util";
import { previewRetained, releaseRetained } from "../stage4e/session.mjs";
import { bindGenuineEvaluator } from "../stage4d/verify.mjs";
import { authorizedPreview } from "../stage4f/holder-consent.mjs";
import { enrichPreview } from "./handoff.mjs";

function admitted(path, c) {
  if (c.packet.anchor.synthetic !== false || c.packet.policy.allowSynthetic !== false
    || !fs.existsSync(path)) throw Error("Existing genuine holder policy and retained state required; do not reset state");
}
export async function previewMCP(path, c, handoff) {
  admitted(path, c);
  const ticket = await previewRetained(path, c, bindGenuineEvaluator);
  return enrichPreview(handoff, c, ticket);
}
export async function releaseMCP(path, c, handoff, rawPreview, interactionReceipt, key) {
  admitted(path, c);
  const ticket = await previewRetained(path, c, bindGenuineEvaluator);
  const current = enrichPreview(handoff, c, ticket);
  const saved = JSON.parse(rawPreview);
  if (!isDeepStrictEqual(saved, current)
    || authorizedPreview(rawPreview, interactionReceipt) !== current.id)
    throw Error("Disclosure changed; fresh native authorization required");
  // The human authorized the exact enriched view. Confirm the corresponding
  // original engine ticket only after that binding check. The engine rechecks
  // credential/request state and durably consumes holder authorization.
  return releaseRetained(path, c, key, ticket, ticket.id, bindGenuineEvaluator);
}
