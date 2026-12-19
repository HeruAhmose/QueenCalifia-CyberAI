import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

const home = "https://heruahmose.github.io/QueenCalifia-CyberAI/";
const payload = "?trai_v=5.2&trai_from=trai&trai_to=califia&trai_tx=abc123";
// Deliver the known entry document to Chromium normally, never parse or execute
// pieces of its markup in this process. External requests are all aborted.
const documentBytes = await readFile(new URL("../index.html", import.meta.url));
const chrome = process.env.CHROME_BIN || ["google-chrome", "chromium", "chromium-browser"]
  .map(name => {
    try { return execFileSync("which", [name], { encoding: "utf8" }).trim(); }
    catch { return ""; }
  }).find(Boolean);
assert(chrome, "Set CHROME_BIN to an installed Chromium executable");

const profile = await mkdtemp(join(tmpdir(), "qc-portal-opening-"));
const browser = spawn(chrome, [
  "--headless", "--no-sandbox", "--disable-dev-shm-usage", "--disable-background-networking",
  "--remote-debugging-port=0", "--remote-debugging-address=127.0.0.1",
  `--user-data-dir=${profile}`, "about:blank",
], { stdio: "ignore" });
let connection;
let startupError;
browser.on("error", error => { startupError = error; });
const pending = new Map();
const waiters = new Map();
let id = 0;

function send(method, params = {}) {
  const sequence = ++id;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pending.delete(sequence);
      reject(new Error(`Chromium command timed out: ${method}`));
    }, 10000);
    pending.set(sequence, data => {
      clearTimeout(timer);
      return data.error ? reject(new Error(data.error.message)) : resolve(data.result);
    });
    connection.send(JSON.stringify({ id: sequence, method, params }));
  });
}

try {
  let port;
  for (let i = 0; i < 100 && !port; i++) {
    if (startupError) throw startupError;
    try { port = (await readFile(join(profile, "DevToolsActivePort"), "utf8")).split("\n")[0]; }
    catch { await delay(100); }
  }
  assert.match(port || "", /^\d+$/);
  const target = (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json())
    .find(item => item.type === "page");
  connection = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    connection.addEventListener("open", resolve, { once: true });
    connection.addEventListener("error", reject, { once: true });
  });

  const allowedDocuments = new Set();
  connection.addEventListener("message", ({ data }) => {
    const message = JSON.parse(data);
    if (message.id) {
      const complete = pending.get(message.id);
      pending.delete(message.id);
      complete?.(message);
    } else if (message.method === "Fetch.requestPaused") {
      const { requestId, request, resourceType } = message.params;
      if (resourceType === "Document" && allowedDocuments.has(request.url.split("#")[0])) {
        void send("Fetch.fulfillRequest", {
          requestId, responseCode: 200,
          responseHeaders: [{ name: "Content-Type", value: "text/html; charset=utf-8" }],
          body: documentBytes.toString("base64"),
        }).catch(() => {});
      } else {
        void send("Fetch.failRequest", { requestId, errorReason: "BlockedByClient" }).catch(() => {});
      }
    } else {
      const done = waiters.get(message.method);
      if (done) { waiters.delete(message.method); done(); }
    }
  });
  await send("Page.enable");
  await send("Fetch.enable", { patterns: [{ urlPattern: "*" }] });
  await send("Page.addScriptToEvaluateOnNewDocument", { source: `
    if (!history.state?.retained) {
      const previous = new URL(location.href).searchParams.get("trai_tx") === "abc124"
        ? { qcPortalOpening: "trai:abc123" } : {};
      history.replaceState({ retained: true, ...previous }, "");
    }
    document.addEventListener("DOMContentLoaded", () => {
      document.documentElement.dataset.testRetained = String(history.state?.retained === true);
      document.documentElement.dataset.testUrl = location.href;
    }, { once: true });
  ` });

  async function open(href, expected, reload = false) {
    allowedDocuments.add(href.split("#")[0]);
    const loaded = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("Document did not load")), 10000);
      waiters.set("Page.loadEventFired", () => { clearTimeout(timer); resolve(); });
    });
    await send(reload ? "Page.reload" : "Page.navigate", reload ? {} : { url: href });
    await loaded;
    const { root } = await send("DOM.getDocument");
    const { nodeId } = await send("DOM.querySelector", { nodeId: root.nodeId, selector: "html" });
    const { attributes } = await send("DOM.getAttributes", { nodeId });
    const attrs = new Map();
    for (let i = 0; i < attributes.length; i += 2) attrs.set(attributes[i], attributes[i + 1]);
    assert.equal(attrs.get("data-trai-authored-entry"), expected, href);
    assert.equal(attrs.get("data-test-retained"), "true", "Unrelated history state must survive");
    assert.equal(attrs.get("data-test-url"), href, "Presentation entry must not change the URL");
  }

  await open(home + payload, "califia");
  await open(home + payload, undefined, true);
  await open(home + payload.replace("abc123", "abc124"), "califia");
  for (const href of [
    home, home + payload + "#ridge", home + payload + "&replay=1",
    home + payload + "&classroom=1", home + payload + "&trai_tx=duplicate",
    home + payload.replace("trai_from=trai", "trai_from=califia"),
    home + payload.replace("trai_from=trai", "trai_from=unknown"),
    home + payload.replace("5.2", "5"), home + payload.replace("abc123", "abc_123"),
    home + payload.replace("abc123", "x".repeat(21)),
    home + "index.html" + payload, home.replace("heruahmose", "example") + payload,
  ]) await open(href, undefined);

  await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] });
  await open(home + payload, undefined);
  await send("Emulation.setEmulatedMedia", { features: [] });
  await send("Page.addScriptToEvaluateOnNewDocument", {
    source: 'history.replaceState = () => { throw new Error("History unavailable"); };',
  });
  await open(home + payload, undefined);
  console.log("PASS: browser portal one-use entry, unchanged URL/history, motion preference, and failure cases.");
} finally {
  connection?.close();
  if (browser.pid && browser.exitCode === null) {
    const stopped = new Promise(resolve => browser.once("exit", resolve));
    browser.kill();
    await stopped;
  }
  await rm(profile, { recursive: true, force: true });
}
