import test from "node:test";
import assert from "node:assert/strict";
import { UNREACHABLE_MESSAGE, plainRequestError } from "./plainRequestError.js";

test("a dropped connection reads as plain words in every browser", () => {
  const logged = [];
  for (const words of ["Failed to fetch", "NetworkError when attempting to fetch resource.", "Load failed"]) {
    const cause = new TypeError(words);
    const error = plainRequestError(cause, { api: "https://api.example", origin: "https://site.example", log: (line) => logged.push(line) });
    assert.equal(error.message, UNREACHABLE_MESSAGE);
    assert.equal(error.cause, cause);
  }
  assert.doesNotMatch(UNREACHABLE_MESSAGE, /DevTools|CORS|VITE|https?:/);
  assert.equal(logged.length, 1);
  assert.match(logged[0], /QC_CORS_ORIGINS.*https:\/\/site\.example/);
});

test("other errors keep their own message", () => {
  const error = new Error("insufficient_permissions");
  assert.equal(plainRequestError(error), error);
  assert.equal(plainRequestError("HTTP 500").message, "HTTP 500");
  assert.equal(plainRequestError(null).message, "Backend request failed.");
});
