import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import test from "node:test";
import { ART, PRINCIPLES, REVIEWED_COMMIT, MOVEMENT_ART } from "../src/lib/sovereignTwelve.mjs";

test("twelve distinct source-backed governance chapters", () => {
  assert.match(REVIEWED_COMMIT, /^[0-9a-f]{40}$/);
  assert.equal(PRINCIPLES.length, 12);
  assert.equal(new Set(PRINCIPLES.map(p => p.principle)).size, 12);
  for (const [index, p] of PRINCIPLES.entries()) {
    assert.equal(p.id, String(index + 1).padStart(2, "0"));
    assert.ok(p.description && p.experiment);
    assert.match(p.source, /^sovereignty\/[a-z_]+\.py$/);
    assert.match(p.testFile, /^tests\/test_sovereignty(?:_v\d+)?\.py$/);
    assert.match(p.test, /^test_[a-z0-9_]+$/);
    assert.ok(readFileSync(new URL("../../" + p.source, import.meta.url), "utf8").length > 0);
    const lines = readFileSync(new URL("../../" + p.testFile, import.meta.url), "utf8").split("\n");
    assert.ok(lines[p.line - 1].includes("def " + p.test + "("));
  }
});
test("local concept art integrity and delivery budget", () => {
  assert.equal(ART.assets.length, 2);
  let total = 0;
  for (const a of ART.assets) {
    const data = readFileSync(new URL("../public/qc-assets/cinematic/" + a.name, import.meta.url));
    assert.equal(data.length, a.bytes);
    assert.equal(data.subarray(0, 4).toString(), "RIFF");
    assert.equal(data.subarray(8, 12).toString(), "WEBP");
    assert.equal(createHash("sha256").update(data).digest("hex"), a.sha256);
    total += data.length;
  }
  assert.ok(total <= 272 * 1024);
});

test("approved movement art is integrity-pinned and bounded", () => {
  assert.deepEqual(Object.keys(MOVEMENT_ART).sort(), ["Continuity", "Form"]);
  let total = 0;
  for (const [movement, art] of Object.entries(MOVEMENT_ART)) {
    assert.ok(PRINCIPLES.some(p => p.movement === movement));
    assert.match(art.name, /^[a-z]+\.webp$/);
    assert.equal(art.width, 1280);
    assert.equal(art.height, 720);
    assert.match(art.sourceSha256, /^[0-9a-f]{64}$/);
    const data = readFileSync(new URL("../public/qc-assets/cinematic/" + art.name, import.meta.url));
    assert.equal(data.length, art.bytes);
    assert.equal(data.subarray(0, 4).toString(), "RIFF");
    assert.equal(data.subarray(8, 12).toString(), "WEBP");
    assert.equal(createHash("sha256").update(data).digest("hex"), art.sha256);
    assert.ok(data.length <= 224 * 1024);
    total += data.length;
  }
  assert.ok(total <= 448 * 1024);
});
