import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import ts from "typescript";
import {
  deviceTransport,
  DEVICE_ORIGIN,
  type DeviceFixture,
  type DeviceControl,
  type DeviceAudit,
} from "../apps/evt-ui-expo/src/testing/stage4eDevice";
const fixture: DeviceFixture = {
  synthetic: true,
  credential: "synthetic-test-only~",
  fingerprint: "fingerprint",
  requestId: "11111111-1111-4111-8111-111111111111",
  owner: {
    id: "owner",
    email: "owner@example.invalid",
    token: "owner-test-token",
  },
  other: {
    id: "other",
    email: "other@example.invalid",
    token: "other-test-token",
  },
  claims: { employer: "Synthetic Example Employer" },
};
test("offline device transport never delegates unknown/prod URLs or mutations", async () => {
  const c: DeviceControl = {
      account: "owner",
      unavailable: false,
      malformed: false,
      shareFailure: false,
    },
    a: DeviceAudit = {
      calls: 0,
      blockedNetwork: 0,
      credentialSuccess: 0,
      credentialDenied: 0,
      unavailable: 0,
    };
  const call = deviceTransport(fixture, () => c, a);
  for (const url of [
    "https://api.cvera.app/v1/requests",
    DEVICE_ORIGIN + ".attacker.invalid/v1/requests",
  ])
    assert.equal((await call(url)).status, 403);
  assert.equal(
    (await call(DEVICE_ORIGIN + "/v1/requests", { method: "POST" })).status,
    403,
  );
  assert.equal(a.blockedNetwork, 3);
});
test("offline synthetic holder/session/unavailable boundaries are explicit", async () => {
  const c: DeviceControl = {
      account: "owner",
      unavailable: false,
      malformed: false,
      shareFailure: false,
    },
    a: DeviceAudit = {
      calls: 0,
      blockedNetwork: 0,
      credentialSuccess: 0,
      credentialDenied: 0,
      unavailable: 0,
    };
  const call = deviceTransport(fixture, () => c, a),
    url = DEVICE_ORIGIN + `/v1/requests/${fixture.requestId}/credential`;
  const owner = { headers: { Authorization: "Bearer " + fixture.owner.token } },
    other = { headers: { Authorization: "Bearer " + fixture.other.token } };
  assert.equal((await call(url, owner)).status, 200);
  assert.equal((await call(url, other)).status, 404);
  c.account = "other";
  assert.equal((await call(url, owner)).status, 404);
  assert.equal((await call(url, other)).status, 404);
  c.account = "signed-out";
  assert.equal((await call(url, owner)).status, 401);
  c.account = "owner";
  c.unavailable = true;
  assert.equal((await call(url, owner)).status, 503);
  assert.equal(a.credentialDenied, 3);
  assert.equal(a.unavailable, 1);
});
function native(share: (x: unknown) => Promise<unknown>) {
  const files: { raw?: string; deleted: boolean; uri: string }[] = [];
  class File {
    uri = "file:///private-app-cache/cvera-credential-test.sd-jwt";
    exists = false;
    data = { raw: "", deleted: false, uri: this.uri };
    constructor(..._: unknown[]) {
      files.push(this.data);
    }
    create(options: unknown) {
      assert.deepEqual(options, { overwrite: false });
      this.exists = true;
    }
    write(raw: string) {
      this.data.raw = raw;
    }
    delete() {
      this.data.deleted = true;
      this.exists = false;
    }
  }
  const code = ts.transpileModule(
      fs.readFileSync(
        "apps/evt-ui-expo/src/api/credentialNativeExport.ts",
        "utf8",
      ),
      { compilerOptions: { module: ts.ModuleKind.CommonJS } },
    ).outputText,
    m = {
      exports: {} as { shareIOSCredential: (raw: string) => Promise<string> },
    };
  new Function("require", "module", "exports", code)(
    (name: string) => {
      if (name === "expo-file-system")
        return { File, Paths: { cache: "private-cache" } };
      if (name === "expo-crypto") return { randomUUID: () => "test" };
      if (name === "react-native")
        return { Share: { share, dismissedAction: "dismissed" } };
      throw Error(name);
    },
    m,
    m.exports,
  );
  return { files, ...m.exports };
}
test("iOS shares a real signed file URL, retaining exact bytes and deleting temporary file", async () => {
  let sent: unknown;
  const x = native(async (p) => {
    sent = p;
    return { action: "shared" };
  });
  const raw = "exact signed bytes~";
  assert.equal(await x.shareIOSCredential(raw), "exported");
  assert.deepEqual(sent, {
    title: "Cvera portable credential",
    url: x.files[0].uri,
  });
  assert.equal(x.files[0].raw, raw);
  assert.equal(x.files[0].deleted, true);
});
test("iOS cancellation and failure both clean up private temporary export", async () => {
  const c = native(async () => ({ action: "dismissed" }));
  assert.equal(await c.shareIOSCredential("signed~"), "cancelled");
  assert.equal(c.files[0].deleted, true);
  const e = native(async () => {
    throw Error("controlled failure");
  });
  await assert.rejects(() => e.shareIOSCredential("signed~"));
  assert.equal(e.files[0].deleted, true);
});

// Exercise actual config callbacks: the harness must exclude local production
// dotenv overrides while ordinary app bundling remains untouched.
test("device Metro excludes dotenv contexts only for explicit offline harness", async () => {
  const vm = await import("node:vm");
  const source = fs.readFileSync("apps/evt-ui-expo/metro.config.js", "utf8");
  for (const enabled of [false, true]) {
    const preserved = /already-blocked/;
    const sandbox = {
      module: { exports: {} as any },
      __dirname: "/test/app.with-dot",
      process: { env: enabled ? { EXPO_PUBLIC_STAGE4E_DEVICE: "1" } : {} },
      require: (name: string) => name === "expo/metro-config"
        ? { getDefaultConfig: () => ({ resolver: { blockList: [preserved] } }) }
        : { withNativewind: (config: any) => config },
    };
    vm.runInNewContext(source, sandbox);
    const rules = sandbox.module.exports.resolver.blockList as RegExp[];
    assert.equal(rules.length, enabled ? 2 : 1);
    assert.equal(rules.some(r => r.test("already-blocked")), true);
    for (const name of [".env", ".env.local", ".env.development.local"]) {
      assert.equal(rules.some(r => r.test(`/test/app.with-dot/${name}`)), enabled);
    }
    assert.equal(rules.some(r => r.test("/test/appXwith-dot/.env")), false);
  }
});
test("scene compatibility preserves idempotent config and rejects competing scene owners", async () => {
  const vm = await import("node:vm");
  let plist: ((c: any) => any) | undefined;
  const sandbox = { module: { exports: null as any }, require: (name: string) => {
    if (name === "expo/config-plugins") return {
      withInfoPlist: (c: any, fn: any) => { plist = fn; return c; },
      withDangerousMod: (c: any) => c, withXcodeProject: (c: any) => c, IOSConfig: {},
    };
    return {};
  }};
  vm.runInNewContext(fs.readFileSync("apps/evt-ui-expo/plugins/withCveraScene.js", "utf8"), sandbox);
  sandbox.module.exports({});
  const c = { modResults: {} as any }; plist!(c);
  assert.equal(c.modResults.UIApplicationSceneManifest.UIApplicationSupportsMultipleScenes, false);
  assert.equal(c.modResults.UIApplicationSceneManifest.UISceneConfigurations.UIWindowSceneSessionRoleApplication[0].UISceneDelegateClassName, "$(PRODUCT_MODULE_NAME).CveraSceneDelegate");
  assert.doesNotThrow(() => plist!(c));
  assert.throws(() => plist!({modResults: {UIApplicationSceneManifest: {anotherScene: true}}}), /explicit reconciliation/);
});
