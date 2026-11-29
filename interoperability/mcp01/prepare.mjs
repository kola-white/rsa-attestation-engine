// Existing synthetic issuer and holder clients prepare artifacts; the independent
// TypeScript client never imports this module or any verification implementation.
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { randomBytes, createHash } from "node:crypto";
import { context, transaction } from "../stage4e/client.mjs";
const [directory, baseline] = process.argv.slice(2),
  root = path.resolve(import.meta.dirname, "../..");
fs.mkdirSync(directory, { mode: 0o700 });
const f = (n) => path.join(directory, n),
  put = (n, x) =>
    fs.writeFileSync(f(n), JSON.stringify(x), { mode: 0o600, flag: "wx" }),
  read = (n) => JSON.parse(fs.readFileSync(f(n), "utf8"));
const pass = randomBytes(32).toString("base64url"),
  source = f("holder");
execFileSync(
  process.execPath,
  [path.join(root, "interoperability/stage4e/demo.mjs"), source],
  { input: pass, stdio: ["pipe", "pipe", "pipe"] },
);
const packet = JSON.parse(
    fs.readFileSync(path.join(source, "active-trust.json")),
  ),
  verifiers = JSON.parse(fs.readFileSync(path.join(source, "verifiers.json"))),
  now = packet.policy.now + 1;
const presentations = [],
  contexts = [];
for (const v of verifiers) {
  const cfg = {
    packet: path.join(source, "active-trust.json"),
    credential: path.join(source, "retained.sd-jwt"),
    request: path.join(source, v.id + ".request.jwt"),
    verifiers: path.join(source, "verifiers.json"),
    now,
  };
  put(v.id + ".holder-config.json", cfg);
  const call = (op, args) =>
    execFileSync(
      process.execPath,
      [path.join(root, "interoperability/stage4e/cli.mjs"), op, ...args],
      { input: pass, encoding: "utf8", stdio: ["pipe", "pipe", "pipe"] },
    );
  const ticket = JSON.parse(call("preview", [f(v.id + ".holder-config.json")]));
  put(v.id + ".ticket.json", ticket);
  // Explicit consent is synthetic holder-test control, never a tool assertion.
  const out = f(v.id + ".presentation");
  call("present", [
    f(v.id + ".holder-config.json"),
    f(v.id + ".ticket.json"),
    path.join(source, "holder.vault"),
    ticket.id,
    out,
  ]);
  presentations.push(fs.readFileSync(out, "utf8"));
  const req = fs.readFileSync(cfg.request, "utf8"),
    c = context(packet, req, verifiers, now).input;
  c.transaction = transaction(req);
  contexts.push(c);
}
const tx = (p, c) => ({
    trust: structuredClone(p),
    context: structuredClone(c),
  }),
  a = tx(packet, contexts[0]),
  b = tx(packet, contexts[1]);
for (const t of [a, b]) {
  t.trust.policy.now = now;
  t.context.base.policy.now = now;
}
const scenarios = {
  a,
  b,
  malformed: tx(a.trust, a.context),
  copied: tx(a.trust, a.context),
  unauthorized: tx(a.trust, a.context),
  stale: tx(a.trust, a.context),
  missing: tx(a.trust, a.context),
  invalid: tx(a.trust, a.context),
  expired: tx(a.trust, a.context),
  revoked: tx(read("holder/issuance/revoked.json"), a.context),
  cross: tx(b.trust, b.context),
};
scenarios.unauthorized.context.verifiers =
  scenarios.unauthorized.context.verifiers.map((v) => ({ ...v, allow: false }));
scenarios.stale.trust.policy.maxStatusAgeSeconds = 0;
scenarios.missing.trust.trustMaterial = null;
scenarios.invalid.trust.statusMaterial.jws = "invalid.status.jwt";
scenarios.expired.context.transaction.expires = now - 1;
const inputs = {
  a: presentations[0],
  b: presentations[1],
  malformed: "not-a-presentation",
  copied: packet.credential,
  unauthorized: presentations[0],
  stale: presentations[0],
  missing: presentations[0],
  invalid: presentations[0],
  expired: presentations[0],
  revoked: presentations[0],
  cross: presentations[0],
};
const refs = Object.fromEntries(
  Object.keys(scenarios).map((n) => [n, randomBytes(24).toString("base64url")]),
);
const cases = {};
for (const [n, t] of Object.entries(scenarios)) {
  t.trust.policy.now = now;
  t.context.base.policy.now = now;
  t.context.presentation = "";
  const inContext = { ...t.context, presentation: inputs[n] };
  const expected = JSON.parse(
    execFileSync(baseline, [], {
      input: JSON.stringify({
        inputs: [t.trust],
        presentations: [inContext],
        mode: "presentation",
      }),
      encoding: "utf8",
    }),
  )[0];
  cases[n] = {
    args: { transactionRef: refs[n], presentation: inputs[n] },
    expected,
  };
}
const config = (which) => ({
  version: 1,
  principal: "synthetic-operator-" + which,
  verificationTime: now,
  transactions: Object.fromEntries(
    Object.entries(scenarios)
      .filter(([n]) => (which === "a" ? n !== "b" : n === "b"))
      .map(([n, t]) => [refs[n], t]),
  ),
});
put("config-a.json", config("a"));
put("config-b.json", config("b"));
for (const n of ["a", "b"]) fs.mkdirSync(f("state-" + n), { mode: 0o700 });
const issuance = read("holder/issuance/issuance.json");
put("client.json", {
  cases,
  issuance,
  credentialFingerprint: createHash("sha256")
    .update(packet.credential)
    .digest("hex"),
  presentationFingerprints: presentations.map((x) =>
    createHash("sha256").update(x).digest("hex"),
  ),
});
// The verifier environment receives only these files. Holder vault/password and
// issuer setup tree are deliberately excluded from the clean client sandbox.
console.log(
  JSON.stringify({
    syntheticAttestations: issuance.syntheticAttestations,
    issuances: issuance.issuanceCalls,
    publicFiles: ["config-a.json", "config-b.json", "client.json"],
  }),
);
