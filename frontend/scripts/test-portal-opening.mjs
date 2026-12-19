import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const html = fs.readFileSync(new URL("../index.html", import.meta.url), "utf8");
const code = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)]
  .find(([, source]) => source.includes("qcPortalOpening"))?.[1];
assert(code, "Early portal entry script must run before the shared handoff consumes the URL");

const home = "https://heruahmose.github.io/QueenCalifia-CyberAI/";
const payload = "?trai_v=5.2&trai_from=trai&trai_to=califia&trai_tx=abc123";
function read(href, { state = { retained: true }, reduced = false, fail = false } = {}) {
  const html = { dataset: {} };
  const history = {
    state,
    replaceState(newState, title, url) {
      if (fail) throw new Error("History unavailable");
      assert.equal(url, undefined, "Visual marker must not alter URL or navigation stack");
      this.state = newState;
    },
  };
  vm.runInNewContext(code, {
    URL,
    document: { documentElement: html },
    window: { location: { href }, matchMedia: () => ({ matches: reduced }), history },
  });
  return { value: html.dataset.traiAuthoredEntry, state: history.state };
}

const pass = read(home + payload);
assert.equal(pass.value, "califia");
assert.equal(pass.state.retained, true);
assert.equal(read(home + payload, { state: pass.state }).value, undefined);
assert.equal(read(home + payload.replace("abc123", "abc124"), { state: pass.state }).value, "califia");
for (const url of [
  home, home + payload + "#ridge", home + payload + "&replay=1",
  home + payload + "&classroom=1", home + payload + "&trai_tx=duplicate",
  home + payload.replace("trai_from=trai", "trai_from=califia"),
  home + payload.replace("trai_from=trai", "trai_from=unknown"),
  home + payload.replace("5.2", "5"), home + payload.replace("abc123", "abc_123"),
  home + payload.replace("abc123", "x".repeat(21)),
  home + "index.html" + payload, home.replace("heruahmose", "example") + payload,
]) assert.equal(read(url).value, undefined, url);
assert.equal(read(home + payload, { reduced: true }).value, undefined);
assert.equal(read(home + payload, { fail: true }).value, undefined);
console.log("PASS: one-use entry, navigation state, motion preference and 13 fail-closed inputs.");
