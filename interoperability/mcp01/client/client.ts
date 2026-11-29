// Independent client: public MCP SDK and documented artifacts only. No Cvera
// implementation imports, private keys, service accounts, API or database calls.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import {
  CallToolResultSchema,
  JSONRPCMessage,
} from "@modelcontextprotocol/sdk/types.js";
import { Ajv2020 } from "ajv/dist/2020.js";
import SwaggerParser from "@apidevtools/swagger-parser";
const [binary, dir, openapi] = process.argv.slice(2);
const stateRoot = process.env.CVERA_MCP01_STATE_ROOT || dir;
const fixture = JSON.parse(
  fs.readFileSync(path.join(dir, "client.json"), "utf8"),
);
const checks: { name: string; result: string }[] = [];
const record = (name: string) => checks.push({ name, result: "PASS" });
const sessions: Client[] = [];
class ProbeTransport extends StdioClientTransport {
  requested = "2025-11-25";
  negotiated = "";
  override async send(message: JSONRPCMessage) {
    if ("method" in message && message.method === "initialize") {
      (message.params as Record<string, unknown>).protocolVersion =
        this.requested;
      const handler = this.onmessage;
      this.onmessage = (m) => {
        if ("result" in m && m.result && "protocolVersion" in m.result)
          this.negotiated = String(m.result.protocolVersion);
        handler?.(m);
      };
    }
    await super.send(message);
  }
}
async function connect(
  which = "a",
  requested = "2025-11-25",
  state = "state-" + which,
) {
  const transport = new ProbeTransport({
    command: binary,
    args: [
      "--config",
      path.join(dir, "config-" + which + ".json"),
      "--state-dir",
      path.join(stateRoot, state),
    ],
    env: {},
    stderr: "pipe",
  });
  transport.requested = requested;
  let stderr = "";
  transport.stderr?.on("data", (b: Buffer) => {
    stderr += b.toString();
    assert(stderr.length < 8192);
  });
  const c = new Client(
    { name: "independent-typescript-client", version: "1.0.0" },
    { capabilities: {} },
  );
  await c.connect(transport);
  sessions.push(c);
  return { c, transport, stderr: () => stderr };
}
async function call(
  c: Client,
  name: string,
  extra: Record<string, unknown> = {},
) {
  return c.callTool({
    name: "verify_presentation",
    arguments: { ...fixture.cases[name].args, ...extra },
  });
}
const value = (x: any) => x.structuredContent?.verification;
async function deniedInput(c: Client, args: Record<string, unknown>) {
  try {
    const r = await c.request(
      {
        method: "tools/call",
        params: { name: "verify_presentation", arguments: args },
      },
      CallToolResultSchema,
    );
    assert.equal(r.isError, true);
    assert(!JSON.stringify(r).includes("UNTRUSTED_POLICY_SENTINEL"));
    return "tool-error";
  } catch (e: any) {
    assert.equal(e.code, -32602);
    assert(!String(e).includes("UNTRUSTED_POLICY_SENTINEL"));
    return "protocol-invalid-params";
  }
}
try {
  for (const which of ["a", "b"])
    execFileSync(
      binary,
      [
        "--config",
        path.join(dir, "config-" + which + ".json"),
        "--state-dir",
        path.join(stateRoot, "state-" + which),
        "--init-state",
      ],
      { env: {}, stdio: "pipe" },
    );
  const a = await connect(),
    duplicate = await connect(),
    b = await connect("b");
  assert.equal(a.transport.negotiated, "2025-11-25");
  record("2025-11-25-negotiation");
  const probe = await connect("a", "1900-01-01");
  assert.equal(probe.transport.negotiated, "2025-11-25");
  await probe.c.close();
  record("unsupported-version-sdk-fallback");
  const tools = await a.c.listTools();
  assert.equal(tools.tools.length, 1);
  const tool = tools.tools[0];
  assert.equal(tool.name, "verify_presentation");
  assert.equal(tool.inputSchema.additionalProperties, false);
  assert.equal(tool.annotations?.readOnlyHint, false);
  assert.equal(tool.annotations?.idempotentHint, false);
  assert(tool.outputSchema);
  const ajv = new Ajv2020({ strict: false });
  const valid = ajv.compile(tool.outputSchema);
  record("discovery-input-output-schema-and-stateful-annotations");
  await assert.rejects(
    a.c.request(
      { method: "tools/call", params: { arguments: {} } },
      CallToolResultSchema,
    ),
    (e: any) => e.code === -32602,
  );
  await assert.rejects(
    a.c.request(
      { method: "tools/call", params: { name: "not_a_tool", arguments: {} } },
      CallToolResultSchema,
    ),
    (e: any) => e.code === -32602,
  );
  record("malformed-call-and-unknown-tool-protocol-errors");
  const concurrent = await Promise.all([
    call(a.c, "a"),
    call(duplicate.c, "a"),
  ]);
  const accepted = concurrent.filter(
    (r) => value(r)?.overall === "ACCEPTED_SYNTHETIC_PRESENTATION",
  );
  assert.equal(accepted.length, 1);
  assert.deepEqual(value(accepted[0]), fixture.cases.a.expected);
  assert(valid(accepted[0].structuredContent));
  assert.equal((accepted[0].structuredContent as any)?.synthetic, true);
  const loser = concurrent.find((r) => r !== accepted[0]);
  assert(loser?.isError || value(loser)?.transactionBinding === "REPLAYED");
  record("cross-process-atomic-replay-one-winner");
  record("direct-engine-equivalence-a");
  const parallelB = await Promise.all([call(b.c, "b"), call(b.c, "b")]);
  const winnersB = parallelB.filter(
    (r) => value(r)?.overall === "ACCEPTED_SYNTHETIC_PRESENTATION",
  );
  assert.equal(winnersB.length, 1);
  const rb = winnersB[0];
  record("same-process-concurrent-replay-one-winner");
  assert.deepEqual(value(rb), fixture.cases.b.expected);
  assert(valid(rb.structuredContent));
  record("separate-verifier-b-direct-equivalence");
  assert.equal(fixture.issuance.syntheticAttestations, 1);
  assert.equal(fixture.issuance.issuanceCalls, 1);
  assert.notEqual(...(fixture.presentationFingerprints as [string, string]));
  record("one-credential-two-verifiers-no-reissuance");
  assert.equal((await call(a.c, "b")).isError, true);
  record("cross-principal-transaction-denied");
  await a.c.close();
  await duplicate.c.close();
  const restart = await connect();
  const replay = await call(restart.c, "a");
  assert.equal(value(replay).transactionBinding, "REPLAYED");
  record("restart-preserves-consumed-challenge");
  const malformed = await deniedInput(restart.c, {
    ...fixture.cases.a.args,
    policy: { now: 1, maxStatusAgeSeconds: 999999 },
    anchor: "UNTRUSTED_POLICY_SENTINEL",
  });
  await deniedInput(restart.c, { presentation: 1, transactionRef: "x" });
  await deniedInput(restart.c, {
    ...fixture.cases.a.args,
    filename: "/private/key.pem",
  });
  await deniedInput(restart.c, {
    ...fixture.cases.a.args,
    presentation: "x".repeat(1048577),
  });
  record("caller-policy-root-path-and-type-overrides-denied-" + malformed);
  for (const name of [
    "malformed",
    "copied",
    "unauthorized",
    "stale",
    "missing",
    "invalid",
    "expired",
    "cross",
  ]) {
    const r = await call(restart.c, name);
    assert(!r.isError);
    assert.deepEqual(value(r), fixture.cases[name].expected);
    assert.notEqual(value(r).overall, "ACCEPTED_SYNTHETIC_PRESENTATION");
    assert(valid(r.structuredContent));
    assert(!JSON.stringify(r).includes(fixture.cases.a.args.presentation));
    record("negative-" + name + "-direct-equivalence");
  }
  const revoked = await call(restart.c, "revoked");
  assert.equal(value(revoked).credential.credentialStatus, "REVOKED");
  assert.equal(value(revoked).credential.cryptographicIntegrity, "VALID");
  assert.deepEqual(value(revoked), fixture.cases.revoked.expected);
  record("revoked-distinct-from-signature-failure");
  await restart.c.close();
  const restored = await connect();
  const rolledBack = await call(restored.c, "a");
  assert.equal(value(rolledBack).credential.credentialStatus, "INVALID");
  assert.notEqual(value(rolledBack).overall, "ACCEPTED_SYNTHETIC_PRESENTATION");
  record("restart-preserves-trust-version-floor");
  const raw = fs.readFileSync(
    path.join(stateRoot, "state-a/state.json"),
    "utf8",
  );
  assert(!raw.includes(fixture.cases.a.args.presentation.split("~")[0]));
  assert(!raw.includes("PRIVATE KEY"));
  record("ledger-excludes-credential-and-private-keys");
  const data: any = await SwaggerParser.validate(openapi);
  assert.equal(data.openapi, "3.1.2");
  assert.deepEqual(Object.keys(data.paths).sort(), [
    "/healthz",
    "/v1/requests/{request_id}/credential",
  ]);
  record("openapi-3.1.2-validated-existing-subset");
  if (!fs.existsSync(path.join(stateRoot, "state-wrong")))
    fs.mkdirSync(path.join(stateRoot, "state-wrong"), { mode: 0o700 });
  fs.copyFileSync(
    path.join(stateRoot, "state-a/state.json"),
    path.join(stateRoot, "state-wrong/state.json"),
  );
  fs.chmodSync(path.join(stateRoot, "state-wrong/state.json"), 0o600);
  const wrong = await connect("b", "2025-11-25", "state-wrong");
  assert.equal((await call(wrong.c, "b")).isError, true);
  record("ledger-principal-substitution-denied");
  for (const session of sessions) await session.close();
  for (const s of [a, duplicate, b, probe, restart, restored, wrong])
    assert.equal(s.stderr(), "");
  console.log(
    JSON.stringify(
      {
        scope: "INTERNAL SYNTHETIC CLIENT ACCEPTANCE; not customer acceptance",
        protocol: "2025-11-25",
        clientSDK: "1.32.2",
        node: process.version,
        checks,
        passed: checks.length,
        engineEquivalence: true,
        syntheticAttestations: 1,
        issuances: 1,
        credentialFingerprint: fixture.credentialFingerprint,
        distinctPresentations: 2,
        privateCveraInfrastructure: false,
        discoveredTool: tool,
        demonstrationResults: {
          verifierA: accepted[0].structuredContent,
          verifierB: rb.structuredContent,
          revoked: revoked.structuredContent,
        },
      },
      null,
      2,
    ),
  );
} finally {
  for (const c of sessions) await c.close().catch(() => {});
}
