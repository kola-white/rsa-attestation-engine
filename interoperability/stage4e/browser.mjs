const { default: puppeteer } = await import(
  process.env.CVERA_PUPPETEER_MODULE || "puppeteer"
);
import fs from "node:fs";
import path from "node:path";
import { createServer } from "node:http";
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import assert from "node:assert/strict";
import { serve } from "./server.mjs";
// Keep physical Metro running while independently validating the web build.
const webPort = Number(process.env.CVERA_WEB_TEST_PORT || "8081");
if (!Number.isInteger(webPort) || webPort < 1024 || webPort > 65535)
  throw Error("Invalid local web test port");
const webOrigin = `http://127.0.0.1:${webPort}`;
const root = path.resolve(import.meta.dirname, "../.."),
  dir = fs.mkdtempSync("/private/tmp/cvera-stage4e-browser-");
fs.chmodSync(dir, 0o700);
const pass = randomBytes(32).toString("base64url"),
  now = Math.floor(Date.now() / 1000),
  f = (n) => path.join(dir, n),
  cli = root + "/interoperability/stage4e/cli.mjs";
const run = (op, args, input = pass) =>
  execFileSync(process.execPath, [cli, op, ...args], {
    input,
    encoding: "utf8",
  }).trim();
fs.writeFileSync(f("public.json"), run("init", [f("holder.vault")]));
fs.writeFileSync(
  f("ctx.json"),
  JSON.stringify({
    issuer: "https://cvera.app",
    nonce: "issuer-stage4d-00000000000000000001",
    now,
  }),
);
// Read the actual existing synthetic issuer.
const vectors = JSON.parse(
  fs.readFileSync(root + "/interoperability/stage4b/fixtures/vectors.json"),
);
const cred = vectors.find((x) => x.name === "fresh").input.credential;
const issuer = JSON.parse(Buffer.from(cred.split(".")[1], "base64url")).iss;
fs.writeFileSync(
  f("ctx.json"),
  JSON.stringify({ issuer, nonce: "issuer-stage4d-00000000000000000001", now }),
);
fs.writeFileSync(
  f("proof.jwt"),
  run("proof", [f("holder.vault"), f("ctx.json")]),
);
execFileSync(process.execPath, [
  root + "/interoperability/stage4e/seed.mjs",
  f("public.json"),
  f("proof.jwt"),
  f("seed"),
  f("ctx.json"),
]);
for (const [src, dst] of [
  ["credential.sd-jwt", "retained.sd-jwt"],
  ["trust.json", "active-trust.json"],
  ["verifiers.json", "verifiers.json"],
  ["verifier-a.request.jwt", "verifier-a.request.jwt"],
  ["verifier-b.request.jwt", "verifier-b.request.jwt"],
])
  fs.copyFileSync(f("seed/" + src), f(dst));
const adapter = await serve({
  directory: dir,
  vault: f("holder.vault"),
  passphrase: pass,
  origin: webOrigin,
});
const web = process.env.CVERA_EXPO_WEB_DIRECTORY;
if (!web) throw Error("Build local Expo web and set CVERA_EXPO_WEB_DIRECTORY");
const staticServer = createServer((req, res) => {
  const name =
    req.url === "/" ? "index.html" : decodeURIComponent(req.url.slice(1));
  if (name.includes("..")) {
    res.writeHead(403);
    return res.end();
  }
  try {
    const file = path.join(web, name);
    res.setHeader(
      "Content-Type",
      file.endsWith(".js")
        ? "application/javascript"
        : file.endsWith(".css")
          ? "text/css"
          : file.endsWith(".html")
            ? "text/html"
            : "application/octet-stream",
    );
    res.end(fs.readFileSync(file));
  } catch {
    res.writeHead(404);
    res.end();
  }
});
await new Promise((r) => staticServer.listen(webPort, "127.0.0.1", r));
const browser = await puppeteer.launch({
  executablePath: process.env.CVERA_CHROME_EXECUTABLE,
  headless: true,
  args: ["--no-sandbox"],
});
const page = await browser.newPage();
const errors = [];
page.on("pageerror", (e) => errors.push(e.message));
await page.setRequestInterception(true);
page.on("request", (r) =>
  /^http:\/\/127\.0\.0\.1:/.test(r.url()) || r.url().startsWith("data:")
    ? r.continue()
    : r.abort(),
);
const click = async (text) => {
  await page.waitForFunction(
    (t) =>
      [...document.querySelectorAll("[role=button]")].some(
        (x) => x.textContent === t,
      ),
    {},
    text,
  );
  await page.evaluate(
    (t) =>
      [...document.querySelectorAll("[role=button]")]
        .find((x) => x.textContent === t)
        .click(),
    text,
  );
};
const wait = async (text) =>
  page.waitForFunction((t) => document.body.innerText.includes(t), {}, text);
try {
  await page.setViewport({ width: 1280, height: 900 });
  await page.goto(webOrigin);
  await wait("Portable credentials");
  await page.type('input[aria-label="Local adapter address"]', adapter.url);
  await page.type(
    'input[aria-label="Local capability"]',
    adapter.tokens.holder,
  );
  await click("Open your issued credential");
  await wait("Credential issued");
  await wait("Review request from verifier-a");
  const client = await page.createCDPSession();
  await client.send("Page.setDownloadBehavior", {
    behavior: "allow",
    downloadPath: dir,
  });
  await click("Export signed credential");
  await page.waitForFunction(() =>
    document.body.innerText.includes("Export handed"),
  );
  for (let i = 0; i < 40 && !fs.existsSync(f("cvera-credential.sd-jwt")); i++)
    await new Promise((r) => setTimeout(r, 100));
  assert.equal(
    fs.readFileSync(f("cvera-credential.sd-jwt"), "utf8"),
    fs.readFileSync(f("retained.sd-jwt"), "utf8"),
  );
  await click("Review request from verifier-a");
  await wait("Authorize this disclosure?");
  await page.screenshot({
    path: root + "/docs/validation/stage4e/web-holder-desktop.png",
    fullPage: true,
  });
  await click("Decline or cancel");
  await wait("Cancelled. Nothing disclosed");
  assert.ok(
    !(await page.evaluate(() => document.body.innerText)).includes(
      "Authorize this disclosure?",
    ),
  );
  await click("Review request from verifier-a");
  await wait("Authorize this disclosure?");
  await click("Authorize and create presentation");
  await wait("Presentation created for verifier-a");
  const presentation = await page.evaluate(() => {
    const text = document.body.innerText;
    return text.split("\n").find((x) => x.startsWith("eyJ") && x.includes("~"));
  });
  assert.ok(presentation);
  await click("Independent verifier");
  const input = await page.$('input[aria-label="Local capability"]');
  await input.evaluate((el, value) => {
    Object.getOwnPropertyDescriptor(
      HTMLInputElement.prototype,
      "value",
    ).set.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
  }, adapter.tokens["verifier-a"]);
  await page.$eval(
    'textarea[aria-label="Presentation artifact"]',
    (el, value) => {
      Object.getOwnPropertyDescriptor(
        HTMLTextAreaElement.prototype,
        "value",
      ).set.call(el, value);
      el.dispatchEvent(new Event("input", { bubbles: true }));
    },
    presentation,
  );
  await click("Verify presentation");
  await wait("Synthetic presentation verified under the supplied policy");
  await page.screenshot({
    path: root + "/docs/validation/stage4e/web-verifier-desktop.png",
    fullPage: true,
  });
  await page.setViewport({ width: 390, height: 844 });
  await page.screenshot({
    path: root + "/docs/validation/stage4e/web-verifier-mobile-width.png",
    fullPage: true,
  });
  const dims = await page.evaluate(() => ({
    width: innerWidth,
    scroll: document.documentElement.scrollWidth,
    buttons: [...document.querySelectorAll("[role=button]")].map((x) => ({
      label: x.getAttribute("aria-label"),
      width: x.getBoundingClientRect().width,
      height: x.getBoundingClientRect().height,
    })),
  }));
  assert.ok(dims.scroll <= dims.width + 1);
  assert.ok(dims.buttons.every((x) => x.label && x.height >= 44));
  await click("Verify presentation");
  await wait("Verification not completed");
  await wait("REPLAYED");
  assert.deepEqual(errors, []);
  const result = {
    result: "PASS",
    method:
      "Actual Expo web build; Chrome headless; requests restricted to loopback; dotenv disabled",
    checks: [
      "holder access",
      "actual signed-file download byte equality",
      "authenticated request and full disclosure preview",
      "decline no disclosure",
      "explicit authorization",
      "actual presentation delivery",
      "accountless verifier result",
      "replay denied",
      "390px responsive no horizontal overflow",
      "labeled buttons >=44px",
      "no browser runtime errors",
    ],
    screenshots: [
      "web-holder-desktop.png",
      "web-verifier-desktop.png",
      "web-verifier-mobile-width.png",
    ],
    nativePhysical:
      "NOT EXECUTED; browser viewport is not native-device acceptance",
  };
  fs.writeFileSync(
    root + "/docs/validation/stage4e/browser-results.json",
    JSON.stringify(result, null, 2) + "\n",
  );
  console.log(JSON.stringify(result));
} catch (e) {
  fs.writeFileSync(
    "/private/tmp/cvera-stage4e-browser-debug.txt",
    await page.evaluate(() => document.body.innerText),
  );
  throw e;
} finally {
  await browser.close();
  await new Promise((r) => adapter.server.close(r));
  await new Promise((r) => staticServer.close(r));
}
