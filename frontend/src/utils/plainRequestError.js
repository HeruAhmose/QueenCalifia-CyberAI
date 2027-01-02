export const UNREACHABLE_MESSAGE = "Her backend can't be reached, so there is no live data to show.";

let explained = false;

/**
 * Turn a failed request into an error a person can read. Setup help for whoever runs the site goes
 * to the browser console, once. Any other error is passed on unchanged.
 */
export function plainRequestError(err, { api = "", origin = "", log = console.warn } = {}) {
  const message = String(err?.message || err || "");
  // The same dropped connection, as worded by Chrome, Firefox and Safari.
  if (!/failed to fetch|networkerror|load failed/i.test(message)) {
    return err instanceof Error ? err : new Error(message || "Backend request failed.");
  }
  if (!explained) {
    explained = true;
    log(`No answer from ${api || "this site's own API"}. If it is running, check that QC_CORS_ORIGINS on the API includes ${origin || "this site's address"}, ` +
      "and that this build was made with the right VITE_API_URL (or VITE_SAME_ORIGIN_API=1 behind a proxy).");
  }
  return new Error(UNREACHABLE_MESSAGE, { cause: err });
}
