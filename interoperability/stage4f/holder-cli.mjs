#!/usr/bin/env node
// Operator/holder-local file exchange, not an HTTP/MCP endpoint. Reuses Stage 4E
// encrypted vaults and presentation semantics. No network or database access.
import fs from "node:fs";
import { context } from "../stage4e/client.mjs";
import { safeRead, privateWrite, unlock } from "../stage4e/vault.mjs";
import { previewRetained, releaseRetained, verifyRetained } from "../stage4e/session.mjs";
import { bindGenuineEvaluator } from "../stage4d/verify.mjs";
import { report } from "../stage4e/report.mjs";
import { authorizedPreview } from "./holder-consent.mjs";

function configured(file) {
  // This is a locally installed trusted configuration, not a holder/verifier
  // message. Received material can supply authenticated tokens, never roots,
  // evaluation time, subject, freshness thresholds or authorization policy.
  if (fs.lstatSync(file).mode & 0o077) throw Error("Private configuration required");
  const config = JSON.parse(safeRead(file));
  if (Object.keys(config).sort().join() !== "anchor,credential,material,policy,request,state,verifiers")
    throw Error("Unsupported local configuration");
  if (config.anchor?.synthetic !== false || config.policy?.allowSynthetic !== false)
    throw Error("Explicit genuine-policy configuration required");
  const material = JSON.parse(safeRead(config.material));
  if (Object.keys(material).sort().join() !== "statusMaterial,trustMaterial")
    throw Error("Material cannot install policy");
  const now = Math.floor(Date.now() / 1000);
  const packet = { ...material, anchor: config.anchor, policy: { ...config.policy, now },
    credential: safeRead(config.credential) };
  return { config, c: context(packet, safeRead(config.request),
    JSON.parse(safeRead(config.verifiers)), now) };
}

const [operation, configPath, ...args] = process.argv.slice(2);
try {
  const { config, c } = configured(configPath);
  if (operation === "preview-mcp" && args.length === 2) {
    const { previewMCP } = await import("../mcp03/holder-workflow.mjs");
    const [handoffPath, previewPath] = args;
    const ticket = await previewMCP(config.state, c, JSON.parse(safeRead(handoffPath)));
    privateWrite(previewPath, JSON.stringify(ticket, null, 2) + "\n");
    console.log(JSON.stringify({ previewWritten: true, authorizationRequired: true }));
  } else if (operation === "present-mcp-authorized" && args.length === 5) {
    const { releaseMCP } = await import("../mcp03/holder-workflow.mjs");
    const [handoffPath, previewPath, receiptPath, vaultPath, outputPath] = args;
    const rawPreview = safeRead(previewPath), interactionReceipt = JSON.parse(safeRead(receiptPath));
    authorizedPreview(rawPreview, interactionReceipt);
    const key = unlock(vaultPath, fs.readFileSync(0, "utf8").replace(/\r?\n$/, ""));
    const presentation = await releaseMCP(config.state, c, JSON.parse(safeRead(handoffPath)),
      rawPreview, interactionReceipt, key);
    privateWrite(outputPath, presentation);
    console.log(JSON.stringify({ presentationWritten: true }));
  } else if (operation === "preview" && args.length === 1) {
    const ticket = await previewRetained(config.state, c, bindGenuineEvaluator);
    // Full actual disclosure is written only to the protected holder-local
    // preview file. The human must inspect it before confirming its exact ID.
    privateWrite(args[0], JSON.stringify(ticket, null, 2) + "\n");
    console.log(JSON.stringify({ previewWritten: true, authorizationRequired: true }));
  } else if (["present", "present-authorized"].includes(operation) && args.length === 4) {
    const [ticketPath, confirmedID, vaultPath, outputPath] = args;
    const rawTicket = safeRead(ticketPath);
    const ticket = JSON.parse(rawTicket);
    const confirmation = operation === "present-authorized"
      ? authorizedPreview(rawTicket, JSON.parse(safeRead(confirmedID))) : confirmedID;
    const key = unlock(vaultPath, fs.readFileSync(0, "utf8").replace(/\r?\n$/, ""));
    const presentation = await releaseRetained(config.state, c, key, ticket, confirmation, bindGenuineEvaluator);
    privateWrite(outputPath, presentation);
    console.log(JSON.stringify({ presentationWritten: true }));
  } else if (operation === "verify" && args.length === 1) {
    console.log(JSON.stringify(report(await verifyRetained(config.state, c, safeRead(args[0]), bindGenuineEvaluator))));
  } else throw Error("Unsupported command");
} catch {
  console.error("Operation denied or incomplete. No success receipt; preserve and reconcile existing state, lock and output files before retrying.");
  process.exitCode = 1;
}
