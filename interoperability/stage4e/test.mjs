// End-to-end real process and boundary tests. No static JWTs or private fixtures.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  context,
  preview,
  release,
  evaluate,
  exportCredential,
} from "./client.mjs";
import { unlock, createVault } from "./vault.mjs";
import { State } from "../stage4d/verify.mjs";
import { Store, hash } from "../stage4c/verify.mjs";
import { serve } from "./server.mjs";
import { report } from "./report.mjs";
import { verifyRetained, previewRetained, releaseRetained } from "./session.mjs";
const root = path.resolve(import.meta.dirname, "../.."),
  dir = process.argv[2],
  binary = process.argv[3],
  isolated = process.argv.includes("--isolated");
const cli = path.join(import.meta.dirname, "cli.mjs"),
  pass = randomBytes(32).toString("base64url"),
  now = 1800000000;
fs.mkdirSync(dir, { mode: 0o700, recursive: true });
const f = (n) => path.join(dir, n),
  put = (n, x) =>
    fs.writeFileSync(f(n), typeof x === "string" ? x : JSON.stringify(x), {
      mode: 0o600,
      flag: "wx",
    }),
  read = (n) => JSON.parse(fs.readFileSync(f(n), "utf8"));
const run = (op, args = [], input = "") =>
  execFileSync(process.execPath, [cli, op, ...args], {
    input,
    encoding: "utf8",
    stdio: ["pipe", "pipe", "pipe"],
  }).trim();
const tests = [];
async function test(name, fn) {
  await fn();
  tests.push({ name, result: "PASS" });
}
put("proof-context.json", {
  issuer: "https://cvera.app",
  nonce: "issuer-stage4d-00000000000000000001",
  now,
});
// Authoritative issuer identity comes from existing synthetic profile, not guessed.
const fixture = JSON.parse(
  fs.readFileSync(
    path.join(root, "interoperability/stage4b/fixtures/vectors.json"),
  ),
).find((x) => x.name === "fresh").input;
const issuer = JSON.parse(
  Buffer.from(fixture.credential.split(".")[1], "base64url"),
).iss;
fs.writeFileSync(
  f("proof-context.json"),
  JSON.stringify({ issuer, nonce: "issuer-stage4d-00000000000000000001", now }),
);
put("holder-public.json", JSON.parse(run("init", [f("holder.vault")], pass)));
put(
  "holder-proof.jwt",
  run("proof", [f("holder.vault"), f("proof-context.json")], pass),
);
execFileSync(
  process.execPath,
  [
    path.join(import.meta.dirname, "seed.mjs"),
    f("holder-public.json"),
    f("holder-proof.jwt"),
    f("issuer-output"),
    f("proof-context.json"),
  ],
  { stdio: "pipe" },
);
const source = path.join(dir, "issuer-output"),
  packet = JSON.parse(fs.readFileSync(path.join(source, "trust.json"))),
  verifiers = JSON.parse(fs.readFileSync(path.join(source, "verifiers.json"))),
  credential = packet.credential;
run(
  "import",
  [
    f("holder.vault"),
    f("retained.sd-jwt"),
    path.join(source, "credential.sd-jwt"),
    path.join(source, "trust.json"),
  ],
  pass,
);
run("export", [f("retained.sd-jwt"), f("exported.sd-jwt")]);
put("active-trust.json", packet);
put("verifiers.json", verifiers);
for (const v of verifiers)
  put(
    v.id + ".request.jwt",
    fs.readFileSync(path.join(source, v.id + ".request.jwt"), "utf8"),
  );
await test("one-attestation-one-issuance-exact-retention", () => {
  assert.equal(read("issuer-output/issuance.json").issuanceCalls, 1);
  assert.equal(read("issuer-output/issuance.json").syntheticAttestations, 1);
  assert.equal(fs.readFileSync(f("exported.sd-jwt"), "utf8"), credential);
  assert.equal(fs.readFileSync(f("retained.sd-jwt"), "utf8"), credential);
});
await test("verifier-owned-key-fresh-request-default-deny", async () => {
  const tool = path.join(import.meta.dirname, "request.mjs");
  const invoke = (args) =>
    execFileSync(process.execPath, [tool, ...args], {
      input: pass,
      encoding: "utf8",
    });
  invoke([
    "init",
    f("verifier.vault"),
    f("verifier-record.json"),
    "verifier-new",
  ]);
  invoke([
    "create",
    f("verifier.vault"),
    f("verifier-record.json"),
    f("verifier-request1.jwt"),
  ]);
  invoke([
    "create",
    f("verifier.vault"),
    f("verifier-record.json"),
    f("verifier-request2.jwt"),
  ]);
  const v = read("verifier-record.json");
  assert.equal(v.allow, false);
  const { compactVerify, importSPKI } = await import("jose");
  const r = await compactVerify(
    fs.readFileSync(f("verifier-request1.jwt"), "utf8"),
    await importSPKI(v.key, "RS256"),
    { algorithms: ["RS256"] },
  );
  const m = JSON.parse(new TextDecoder().decode(r.payload));
  assert.equal(m.client_id, v.id);
  const second = JSON.parse(
    Buffer.from(
      fs.readFileSync(f("verifier-request2.jwt"), "utf8").split(".")[1],
      "base64url",
    ),
  );
  assert.notEqual(m.nonce, second.nonce);
});
await test("encrypted-vault-no-private-key-in-credential", () => {
  assert.doesNotMatch(
    fs.readFileSync(f("holder.vault"), "utf8"),
    /PRIVATE KEY|"d"|"p"/,
  );
  assert.doesNotMatch(credential, /PRIVATE KEY/);
  assert.equal(fs.statSync(f("holder.vault")).mode & 0o777, 0o600);
});
await test("wrong-passphrase-no-holder-use", () =>
  assert.throws(() => unlock(f("holder.vault"), "wrong passphrase")));
await test("tampered-vault-rejected", () => {
  const v = JSON.parse(fs.readFileSync(f("holder.vault")));
  v.tag = (v.tag[0] === "A" ? "B" : "A") + v.tag.slice(1);
  put("tampered.vault", v);
  assert.throws(() => unlock(f("tampered.vault"), pass));
});
await test("unsafe-vault-permissions-rejected", () => {
  fs.copyFileSync(f("holder.vault"), f("unsafe.vault"));
  fs.chmodSync(f("unsafe.vault"), 0o644);
  assert.throws(() => unlock(f("unsafe.vault"), pass));
});
const key = unlock(f("holder.vault"), pass),
  state = new State(),
  presentations = [],
  contexts = [];
for (const v of verifiers) {
  const request = fs.readFileSync(f(v.id + ".request.jwt"), "utf8"),
    c = context(packet, request, verifiers, now);
  contexts.push(c);
  const conf = {
    packet: f("active-trust.json"),
    credential: f("exported.sd-jwt"),
    request: f(v.id + ".request.jwt"),
    verifiers: f("verifiers.json"),
    now,
    state: f(v.id + ".state.json"),
  };
  put(v.id + ".config.json", conf);
  const ticket = JSON.parse(run("preview", [f(v.id + ".config.json")]));
  put(v.id + ".ticket.json", ticket);
  let raw;
  if (isolated) {
    const stage = f("holder-session-" + v.id);
    fs.mkdirSync(stage, { mode: 0o700 });
    const runtime = process.env.CVERA_STAGE4E_RUNTIME;
    if (!runtime) throw Error("Isolated runtime required");
    // Only holder vault + exported credential/request/trust. No issuer private key,
    // Cvera sockets, database or issuer seed session is mounted.
    for (const [src, dst] of [
      ["holder.vault", "holder.vault"],
      ["exported.sd-jwt", "credential.sd-jwt"],
      ["active-trust.json", "trust.json"],
      ["verifiers.json", "verifiers.json"],
      [v.id + ".request.jwt", "request.jwt"],
      [v.id + ".ticket.json", "ticket.json"],
    ])
      fs.copyFileSync(f(src), path.join(stage, dst));
    fs.writeFileSync(
      path.join(stage, "config.json"),
      JSON.stringify({
        packet: "/holder/trust.json",
        credential: "/holder/credential.sd-jwt",
        request: "/holder/request.jwt",
        verifiers: "/holder/verifiers.json",
        now,
      }),
    );
    const output = execFileSync(
      "docker",
      [
        "run",
        "--rm",
        "-i",
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--user",
        `${process.getuid()}:${process.getgid()}`,
        "--mount",
        `type=bind,source=${runtime},target=/work,readonly`,
        "--mount",
        `type=bind,source=${stage},target=/holder,readonly`,
        "node:20",
        "node",
        "/work/stage4e/holder-run.mjs",
        "/holder/config.json",
        "/holder/ticket.json",
        "/holder/holder.vault",
      ],
      { input: pass, encoding: "utf8", stdio: ["pipe", "pipe", "pipe"] },
    );
    raw = JSON.parse(output).presentation;
  } else {
    run(
      "present",
      [
        f(v.id + ".config.json"),
        f(v.id + ".ticket.json"),
        f("holder.vault"),
        ticket.id,
        f(v.id + ".presentation"),
      ],
      pass,
    );
    raw = fs.readFileSync(f(v.id + ".presentation"), "utf8");
  }
  presentations.push(raw);
  await test(v.id + "-separate-holder-session", () =>
    assert.ok(raw.startsWith(credential) && raw !== credential),
  );
  await test(v.id + "-persistent-client-verification", () => {
    const r = JSON.parse(
      run("verify", [f(v.id + ".config.json"), putPresentation(v.id, raw)]),
    );
    assert.equal(r.machine.overall, "ACCEPTED_SYNTHETIC_PRESENTATION");
    const repeated = JSON.parse(
      run("verify", [f(v.id + ".config.json"), f(v.id + ".delivered")]),
    );
    assert.equal(repeated.machine.transactionBinding, "REPLAYED");
  });
}
function putPresentation(id, raw) {
  put(id + ".delivered", raw);
  return f(id + ".delivered");
}
await test("two-distinct-presentations-one-unchanged-credential", () => {
  assert.notEqual(presentations[0], presentations[1]);
  for (const p of presentations) assert.ok(p.startsWith(credential));
});
await test("cross-verifier-substitution", async () =>
  assert.notEqual(
    (await evaluate(contexts[1], presentations[0])).overall,
    "ACCEPTED_SYNTHETIC_PRESENTATION",
  ));
await test("copied-credential-without-holder-proof", async () =>
  assert.notEqual(
    (await evaluate(contexts[0], credential)).overall,
    "ACCEPTED_SYNTHETIC_PRESENTATION",
  ));
for (const [name, mutate] of [
  [
    "unknown-verifier",
    (c) => {
      c.input.verifiers = [];
    },
  ],
  [
    "unauthorized-verifier",
    (c) => {
      c.input.verifiers[0].allow = false;
    },
  ],
  [
    "no-full-disclosure-policy",
    (c) => {
      c.input.allowFullDisclosure = false;
    },
  ],
  [
    "tampered-request",
    (c) => {
      c.input.request += "x";
    },
  ],
  [
    "expired-request",
    (c) => {
      c.input.base.policy.now = now + 241;
      c.packet.policy.now = now + 241;
    },
  ],
  [
    "missing-trust",
    (c) => {
      c.packet.trustMaterial = { availability: "UNAVAILABLE" };
    },
  ],
  [
    "stale-status",
    (c) => {
      c.packet.policy.now = now + 901;
      c.input.base.policy.now = now + 901;
    },
  ],
  [
    "invalid-status",
    (c) => {
      c.packet.statusMaterial.jws += "x";
    },
  ],
  [
    "genuine-context-rejects-synthetic",
    (c) => {
      c.packet.policy.allowSynthetic = false;
    },
  ],
])
  await test(name + "-no-disclosure", async () => {
    const c = structuredClone(contexts[0]);
    mutate(c);
    await assert.rejects(() => preview(c, new State()));
  });
await test("scope-context-change-invalidates-consent", async () => {
  const t = await preview(contexts[0], state);
  await assert.rejects(() => release(contexts[1], state, key, t, t.id));
});
await test("missing-holder-authorization", async () =>
  assert.rejects(() => release(contexts[0], state, key, null, "")));
await test("wrong-holder-key", async () => {
  createVault(f("wrong.vault"), pass);
  const t = await preview(contexts[0], state);
  await assert.rejects(() =>
    release(contexts[0], state, unlock(f("wrong.vault"), pass), t, t.id),
  );
});
await test("cancel-has-no-export-or-reissuance", () =>
  assert.equal(fs.readFileSync(f("retained.sd-jwt"), "utf8"), credential));
await test("malformed-credential-export", () => {
  put("malformed", "not a credential");
  assert.throws(() => exportCredential(f("malformed"), f("must-not-exist")));
  assert.equal(fs.existsSync(f("must-not-exist")), false);
});
await test("retained-verifier-state-exclusive-lock", async () => {
  put("blocked.state.lock", "");
  await assert.rejects(() =>
    verifyRetained(f("blocked.state"), contexts[0], presentations[0]),
  );
});
await test("retained-holder-preview-and-authorized-release", async () => {
  const ticket = await previewRetained(f("holder.state"), contexts[0]);
  const raw = await releaseRetained(f("holder.state"), contexts[0], key, ticket, ticket.id);
  assert.equal((await evaluate(contexts[0], raw)).overall, "ACCEPTED_SYNTHETIC_PRESENTATION");
});
await test("retained-holder-separate-context-same-credential", async () => {
  const ticket = await previewRetained(f("holder.state"), contexts[1]);
  const raw = await releaseRetained(f("holder.state"), contexts[1], key, ticket, ticket.id);
  assert.ok(raw.startsWith(credential));
  assert.equal((await evaluate(contexts[1], raw)).overall, "ACCEPTED_SYNTHETIC_PRESENTATION");
});
await test("retained-holder-authorization-reuse-denied", async () => {
  const ticket = await previewRetained(f("holder.state"), contexts[0]);
  await assert.rejects(() => releaseRetained(f("holder.state"), contexts[0], key, ticket, ticket.id));
  assert.equal(fs.existsSync(f("holder.state.lock")), true);
});
// Both engines evaluate identical public sessions, including revocation without
// changing the original credential. No private key enters these sessions.
const revoked = read("issuer-output/revoked.json");
const inputs = [packet, packet, revoked],
  cs = [...contexts, contexts[0]],
  ps = [...presentations, presentations[0]];
const go = JSON.parse(
  execFileSync(binary, [], {
    input: JSON.stringify({
      inputs,
      mode: "presentation",
      presentations: cs.map((c, i) => ({
        ...c.input,
        presentation: ps[i],
        transaction: {
          verifier: verifiers[i === 1 ? 1 : 0].id,
          nonce: JSON.parse(
            Buffer.from(c.input.request.split(".")[1], "base64url"),
          ).nonce,
          requestHash: hash(c.input.request),
          expires: now + 240,
        },
      })),
    }),
    encoding: "utf8",
  }),
);
const js = [];
const ds = new State(),
  rs = new Store();
for (let i = 0; i < inputs.length; i++)
  js.push(
    await evaluate(
      context(inputs[i], cs[i].input.request, verifiers, now),
      ps[i],
      ds,
      rs,
    ),
  );
await test("independent-go-javascript-reuse-revocation-agreement", () => {
  assert.deepEqual(go, js);
  assert.equal(go[0].overall, "ACCEPTED_SYNTHETIC_PRESENTATION");
  assert.equal(go[1].overall, "ACCEPTED_SYNTHETIC_PRESENTATION");
  assert.equal(go[2].credential.credentialStatus, "REVOKED");
  assert.equal(go[2].credential.cryptographicIntegrity, "VALID");
});
put("public-verification.json", {
  inputs,
  mode: "presentation",
  presentations: cs.map((c, i) => ({
    ...c.input,
    presentation: ps[i],
    transaction: {
      verifier: verifiers[i === 1 ? 1 : 0].id,
      nonce: JSON.parse(Buffer.from(c.input.request.split(".")[1], "base64url"))
        .nonce,
      requestHash: hash(c.input.request),
      expires: now + 240,
    },
  })),
});
const svc = await serve({
  directory: dir,
  vault: f("holder.vault"),
  passphrase: pass,
  clock: () => now,
});
const request = async (role, p, body) =>
  fetch(svc.url + p, {
    method: body === undefined ? "GET" : "POST",
    headers: {
      Authorization: `Bearer ${svc.tokens[role] ?? "incorrect"}`,
      ...(body === undefined ? {} : { "Content-Type": "application/json" }),
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
try {
  await test("unauthorized-and-cross-holder-retrieval-denied", async () => {
    assert.equal((await request("incorrect", "/credential")).status, 401);
    assert.equal((await request("verifier-a", "/credential")).status, 403);
  });
  await test("authorized-holder-access-exact-issued-artifact", async () => {
    const r = await request("holder", "/credential");
    assert.equal(r.status, 200);
    assert.equal(r.headers.get("cache-control"), "no-store");
    assert.equal((await r.json()).credential, credential);
  });
  await test("browser-cross-origin-and-query-leakage-denied", async () => {
    assert.equal(
      (
        await fetch(svc.url + "/credential", {
          headers: {
            Origin: "https://attacker.invalid",
            Authorization: `Bearer ${svc.tokens.holder}`,
          },
        })
      ).status,
      403,
    );
    assert.equal(
      (await request("holder", "/credential?token=bad")).status,
      403,
    );
  });
  await test("human-preview-cancel-no-release", async () => {
    assert.equal(
      (
        await request("holder", "/preview", {
          request: contexts[0].input.request,
        })
      ).status,
      200,
    );
    assert.equal((await request("holder", "/cancel", {})).status, 200);
    assert.equal(
      (await request("holder", "/present", { id: "stale" })).status,
      400,
    );
  });
  await test("human-authorize-deliver-verify", async () => {
    const t = await (
      await request("holder", "/preview", {
        request: contexts[0].input.request,
      })
    ).json();
    const raw = await (
      await request("holder", "/present", { id: t.id })
    ).json();
    assert.ok(raw.presentation.startsWith(credential));
    const result = await (
      await request("verifier-a", "/verify", { presentation: raw.presentation })
    ).json();
    assert.match(result.title, /Synthetic presentation verified/);
    const duplicate = await (
      await request("verifier-a", "/verify", { presentation: raw.presentation })
    ).json();
    assert.equal(duplicate.machine.transactionBinding, "REPLAYED");
  });
} finally {
  await new Promise((r) => svc.server.close(r));
}
await test("contradictory-machine-report-never-shows-success", () => {
  const r = report({
    overall: "ACCEPTED_SYNTHETIC_PRESENTATION",
    credential: { credentialStatus: "INVALID" },
  });
  assert.equal(r.title, "Verification not completed");
});
await test("retained-state-rejects-old-good-after-known-revocation", async () => {
  const newContext = context(
    revoked,
    contexts[0].input.request,
    verifiers,
    now,
  );
  const rejected = await verifyRetained(
    f("rollback.state"),
    newContext,
    presentations[0],
  );
  assert.equal(rejected.credential.credentialStatus, "REVOKED");
  const old = await verifyRetained(
    f("rollback.state"),
    contexts[0],
    presentations[0],
  );
  assert.notEqual(old.overall, "ACCEPTED_SYNTHETIC_PRESENTATION");
  assert.equal(old.credential.credentialStatus, "INVALID");
});
await test("all-human-negative-explanations-are-actionable", () => {
  for (const code of [
    "UNKNOWN",
    "UNAVAILABLE",
    "STALE",
    "INVALID",
    "REVOKED",
    "INDETERMINATE",
  ]) {
    const r = report({
      overall: "INDETERMINATE",
      credential: { credentialStatus: code },
    });
    assert.notEqual(
      r.title,
      "Synthetic presentation verified under the supplied policy",
    );
    assert.ok(r.checks[0].explanation.length > 35);
  }
});
console.log(
  JSON.stringify(
    {
      contract: "cvera.stage4e.reuse.v1",
      tests,
      testsPassed: tests.length,
      syntheticAttestations: 1,
      issuanceCalls: 1,
      credentialFingerprint: hash(credential),
      presentationFingerprints: presentations.map(hash),
      independentEvaluations: go.length * 2,
      matching: true,
      holderIsolation: isolated
        ? "network none; readonly holder vault and public runtime; separate sessions; no issuer keys"
        : "separate native holder processes",
      physicalDevice: "NOT EXECUTED",
    },
    null,
    2,
  ),
);
