import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import fs from "node:fs";
import ts from "typescript";
import { fetchCredential } from "../apps/evt-ui-expo/src/api/credential";
const id = "11111111-1111-4111-8111-111111111111";
const raw =
  Buffer.from('{"alg":"RS256","typ":"dc+sd-jwt"}').toString("base64url") +
  "." +
  Buffer.from(
    '{"iss":"https://synthetic.example.invalid","sub":"synthetic-holder"}',
  ).toString("base64url") +
  ".c~";
test("credential retrieval uses authenticated no-store request and preserves exact signed bytes", async () => {
  let seen = false;
  const d = await fetchCredential("https://api.invalid", "session", id, (async (
    url,
    opts,
  ) => {
    seen = true;
    assert.equal(url, "https://api.invalid/v1/requests/" + id + "/credential");
    assert.equal(opts?.cache, "no-store");
    assert.equal(opts?.credentials, "omit");
    assert.equal(opts?.redirect, "error");
    assert.equal(
      (opts?.headers as Record<string, string>).Authorization,
      "Bearer session",
    );
    return new Response(
      JSON.stringify({ credential: raw, mediaType: "application/dc+sd-jwt" }),
    );
  }) as typeof fetch);
  assert.ok(seen);
  assert.equal(d.credential, raw);
});
test("unauthorized, cross-holder, missing, malformed and unavailable artifacts fail closed", async () => {
  for (const code of [401, 403, 404, 503])
    await assert.rejects(() =>
      fetchCredential(
        "https://api.invalid",
        "session",
        id,
        (async () => new Response("{}", { status: code })) as typeof fetch,
      ),
    );
  for (const artifact of [
    { credential: "bad", mediaType: "application/dc+sd-jwt" },
    { credential: raw, mediaType: "text/plain" },
    { credential: "a.b.c~", mediaType: "application/dc+sd-jwt" },
  ])
    await assert.rejects(() =>
      fetchCredential(
        "https://api.invalid",
        "session",
        id,
        (async () => new Response(JSON.stringify(artifact))) as typeof fetch,
      ),
    );
});
function exportModule(
  platform: string,
  share: (x: unknown) => Promise<unknown>,
) {
  const compiled = ts.transpileModule(
    fs.readFileSync("apps/evt-ui-expo/src/api/credentialExport.ts", "utf8"),
    { compilerOptions: { module: ts.ModuleKind.CommonJS } },
  ).outputText;
  const m = {
    exports: {} as { exportPortableCredential: (r: string) => Promise<string> },
  };
  new Function("require", "module", "exports", compiled)(
    (name: string) => {
      if (name === "./credentialNativeExport")
        return {
          shareIOSCredential: () => {
            throw Error("Use the dedicated iOS file-export test");
          },
        };
      assert.equal(name, "react-native");
      return {
        Platform: { OS: platform },
        Share: { share, dismissedAction: "dismissed" },
      };
    },
    m,
    m.exports,
  );
  return m.exports;
}
test("native share transmits exact credential, cancellation and failure preserve the source", async () => {
  let seen: unknown;
  const m = exportModule("android", async (x) => {
    seen = x;
    return { action: "shared" };
  });
  assert.equal(await m.exportPortableCredential(raw), "exported");
  assert.deepEqual(seen, { title: "Cvera portable credential", message: raw });
  assert.equal(
    await exportModule("android", async () => ({
      action: "dismissed",
    })).exportPortableCredential(raw),
    "cancelled",
  );
  await assert.rejects(() =>
    exportModule("android", async () => {
      throw Error("unavailable");
    }).exportPortableCredential(raw),
  );
  await assert.rejects(() => m.exportPortableCredential("not-a-credential"));
});
test("web export preserves bytes and MIME in a signed credential download", async () => {
  const original = {
    document: globalThis.document,
    URL: globalThis.URL,
    setTimeout: globalThis.setTimeout,
  };
  let captured: Blob | undefined,
    clicked = false,
    revoked = false;
  try {
    Object.assign(globalThis, {
      document: {
        createElement: () => ({
          click() {
            clicked = true;
          },
          href: "",
          download: "",
        }),
      },
      URL: {
        createObjectURL: (b: Blob) => {
          captured = b;
          return "blob:local";
        },
        revokeObjectURL: () => {
          revoked = true;
        },
      },
      setTimeout: (fn: () => void) => {
        fn();
        return 1;
      },
    });
    assert.equal(
      await exportModule("web", async () => {
        throw Error("native not expected");
      }).exportPortableCredential(raw),
      "exported",
    );
    assert.equal(await captured!.text(), raw);
    assert.equal(captured!.type, "application/dc+sd-jwt");
    assert.ok(clicked && revoked);
  } finally {
    Object.assign(globalThis, original);
  }
});
