// Single-verifier durable local session. File lock prevents concurrent duplicate
// evaluation; consumed challenges and authenticated rollback state survive restart.
import fs from "node:fs";
import { dirname } from "node:path";
import { safeRead } from "./vault.mjs";
import { State, bindEvaluator } from "../stage4d/verify.mjs";
import { evaluate } from "./client.mjs";
export async function verifyRetained(path, c, presentation, trustedFactory = bindEvaluator) {
  const parent = fs.lstatSync(dirname(path));
  if (!parent.isDirectory() || parent.isSymbolicLink() || parent.mode & 0o077)
    throw Error("Private verifier state directory required");
  const lock = path + ".lock";
  const fd = fs.openSync(lock, "wx", 0o600);
  try {
    let saved = { requests: [], inputs: [] };
    if (fs.existsSync(path)) saved = JSON.parse(safeRead(path, 8 << 20));
    if (
      !Array.isArray(saved.requests) ||
      !Array.isArray(saved.inputs) ||
      saved.inputs.length > 1000
    )
      throw Error("Invalid retained state");
    const state = new State();
    const { verify } = await import("../stage4d/verify.mjs");
    for (const input of saved.inputs) await verify(input, state);
    const replay = {
      consume(k) {
        if (saved.requests.includes(k)) return false;
        saved.requests.push(k);
        return true;
      },
    };
    const result = await evaluate(c, presentation, state, replay, trustedFactory(c.packet, state));
    saved.inputs.push(c.packet);
    // Commit state before returning a positive receipt. On ambiguous write, do not
    // print success or retry automatically. Retain the exclusive lock on failure.
    const tmp = path + ".next";
    let next;
    try {
      next = fs.openSync(tmp, "wx", 0o600);
      fs.writeFileSync(next, JSON.stringify(saved));
      fs.fsyncSync(next);
      fs.closeSync(next);
      next = undefined;
      fs.renameSync(tmp, path);
      const dir = fs.openSync(dirname(path), "r");
      fs.fsyncSync(dir);
      fs.closeSync(dir);
    } catch (e) {
      if (next !== undefined) fs.closeSync(next);
      throw e;
    }
    fs.closeSync(fd);
    fs.unlinkSync(lock);
    return result;
  } catch {
    fs.closeSync(fd);
    throw Error(
      "Verifier state uncertain; reconcile retained state and lock before retrying",
    );
  }
}
