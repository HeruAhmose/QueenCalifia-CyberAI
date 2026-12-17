import test from "node:test";
import assert from "node:assert/strict";
import {
  teach,
  seed,
  predict,
  reference,
  complete,
  evaluate,
  rules,
} from "./classifier.js";
import replay from "./publicReplay.json" with { type: "json" };
test("captured labels agree with the four existing policy records", () => {
  for (const r of replay.requests)
    assert.equal(
      rules[reference(r.role, Math.round(r.confidence * 100))],
      r.rule,
    );
});
test("a reviewed example changes predictions without changing policy or leaking holdout labels", () => {
  assert.equal(predict(seed, "analyst", 91), 2);
  const next = teach(seed, "analyst", 91);
  assert.equal(predict(next, "analyst", 91), 1);
  assert.equal(reference("analyst", 91), 1);
  for (let i = 0; i <= 100; i += 2)
    assert.equal(teach(next, "analyst", i), next);
  assert.equal(teach(next, "analyst", 91), next);
  assert.ok(evaluate(next).matched > evaluate(seed).matched);
  assert.deepEqual(evaluate(complete()), { matched: 101, total: 102 });
  assert.equal(predict(complete(), "analyst", 92), 1);
  assert.equal(reference("analyst", 92), 2);
});
