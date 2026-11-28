// Independent offline holder session: only holder vault plus public inputs.
import fs from "node:fs";
import { unlock, safeRead } from "./vault.mjs";
import { context, preview, release } from "./client.mjs";
import { State } from "../stage4d/verify.mjs";
const [config, ticket, vault] = process.argv.slice(2);
try {
  const cfg = JSON.parse(safeRead(config));
  const p = JSON.parse(safeRead(cfg.packet));
  p.credential = safeRead(cfg.credential);
  const c = context(
    p,
    safeRead(cfg.request),
    JSON.parse(safeRead(cfg.verifiers)),
    cfg.now,
  );
  const state = new State();
  const t = JSON.parse(safeRead(ticket));
  const result = await release(
    c,
    state,
    unlock(vault, fs.readFileSync(0, "utf8").trim()),
    t,
    t.id,
  );
  console.log(JSON.stringify({ presentation: result }));
} catch {
  console.error("Independent holder denied disclosure");
  process.exitCode = 1;
}
