import test from "node:test";
import assert from "node:assert/strict";
import { BUSY_MESSAGE, patientFetch } from "./patientFetch.js";

const reply = (status, retryAfter) => ({ status, headers: new Headers(retryAfter ? { "Retry-After": retryAfter } : {}) });
function harness(replies) {
  let clock = 0;
  const seen = { sent: 0, waits: [], pauses: [] };
  const run = (options = {}) => patientFetch(async () => replies[Math.min(seen.sent++, replies.length - 1)], {
    now: () => clock, sleep: async (ms) => { seen.pauses.push(ms); clock += ms; }, onWait: (on) => seen.waits.push(on), ...options,
  });
  return { seen, run };
}

test("a normal reply is sent once and never reports waiting", async () => {
  for (const status of [200, 400, 401, 403, 500]) {
    const { seen, run } = harness([reply(status)]);
    assert.equal((await run()).status, status);
    assert.deepEqual(seen, { sent: 1, waits: [], pauses: [] });
  }
});

test("a rate-limited request waits, then goes through", async () => {
  const { seen, run } = harness([reply(429, "60"), reply(429), reply(200)]);
  assert.equal((await run()).status, 200);
  assert.equal(seen.sent, 3);
  assert.deepEqual(seen.pauses, [5000, 5000]);
  assert.deepEqual(seen.waits, [true, true, false]);
});

test("waiting is bounded and ends in plain words", async () => {
  const { seen, run } = harness([reply(429, "60")]);
  await assert.rejects(run(), { message: BUSY_MESSAGE });
  assert.equal(seen.sent, 16);
  assert.ok(!/rate_limited/.test(BUSY_MESSAGE));
  assert.equal(seen.waits.at(-1), false);
});

test("a network error is passed on without another attempt", async () => {
  let sent = 0;
  await assert.rejects(patientFetch(async () => { sent += 1; throw new TypeError("Failed to fetch"); }), /Failed to fetch/);
  assert.equal(sent, 1);
});

test("the waiting note clears when the connection fails during a wait", async () => {
  for (const failAt of ["send", "sleep"]) {
    const failure = new TypeError("Failed to fetch");
    const waits = [];
    let sent = 0;
    await assert.rejects(patientFetch(async () => {
      sent += 1;
      if (failAt === "send" && sent === 2) throw failure;
      return reply(429);
    }, { now: () => 0, sleep: async () => { if (failAt === "sleep") throw failure; }, onWait: (on) => waits.push(on) }),
    (error) => error === failure);
    assert.deepEqual(waits, [true, false]);
    assert.equal(sent, failAt === "send" ? 2 : 1);
  }
});
