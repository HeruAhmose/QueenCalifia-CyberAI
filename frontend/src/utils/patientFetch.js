export const BUSY_MESSAGE = "She has reached her request limit for this minute. Close other dashboard tabs, wait a minute, then try again.";

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Send a request, waiting out a rate limit instead of failing on it.
 * A 429 is refused before any work starts, so sending it again cannot run a scan twice.
 * Other replies and network errors are returned or thrown unchanged.
 */
export async function patientFetch(send, { onWait, sleep = wait, now = Date.now, limitMs = 75000 } = {}) {
  const startedAt = now();
  let waited = false;
  for (;;) {
    const reply = await send();
    if (reply.status !== 429) {
      if (waited) onWait?.(false);
      return reply;
    }
    // The server always suggests a full minute, but its window slides, so room often appears sooner.
    const suggested = Number(reply.headers?.get?.("Retry-After"));
    const pause = Math.min(Math.max(suggested > 0 ? suggested * 1000 : 5000, 1000), 5000);
    if (now() - startedAt + pause > limitMs) {
      if (waited) onWait?.(false);
      throw new Error(BUSY_MESSAGE);
    }
    waited = true;
    onWait?.(true);
    await sleep(pause);
  }
}
