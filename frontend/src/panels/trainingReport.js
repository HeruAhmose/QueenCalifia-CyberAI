/** Browser-only, synthetic training-report contract. No network or storage access. */
export const MAX_REPORT_BYTES = 2 * 1024 * 1024;
const MAX_RESULTS = 1000;
const PHASES = new Set(['infrastructure', 'identity', 'functions', 'workflows', 'adversarial', 'production', 'competitive']);
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value) && Object.getPrototypeOf(value) === Object.prototype;
const integer = (value, max = MAX_RESULTS) => Number.isSafeInteger(value) && value >= 0 && value <= max;
const number = value => typeof value === 'number' && Number.isFinite(value) && value >= 0;
const label = value => typeof value === 'string' && value.trim().length > 0 && value.length <= 256 && !/[\u0000-\u001f\u007f]/.test(value);
const rateMatches = (rate, passed, total) => number(rate) && rate <= 100 && Math.abs(rate * 10 - Math.round(rate * 10)) < 1e-8 && Math.abs(rate - (total ? passed / total * 100 : 0)) <= 0.0500000001;
const invalid = () => { throw new Error('Report did not match the training evidence contract.'); };

export function parseTrainingReport(text) {
  if (typeof text !== 'string' || text.length > MAX_REPORT_BYTES || new TextEncoder().encode(text).length > MAX_REPORT_BYTES) invalid();
  let parsed;
  try { parsed = JSON.parse(text); } catch { invalid(); }
  if (!record(parsed) || !record(parsed.meta) || !record(parsed.phase_scores) || !Array.isArray(parsed.results)) invalid();
  const {meta, phase_scores, results} = parsed;
  if (!integer(meta.total_tests) || meta.total_tests < 1 || !integer(meta.total_passed) || meta.total_passed > meta.total_tests || results.length !== meta.total_tests || !rateMatches(meta.pass_rate, meta.total_passed, meta.total_tests)) invalid();
  if (!label(meta.timestamp) || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})?$/.test(meta.timestamp) || !Number.isFinite(Date.parse(meta.timestamp)) || !label(meta.session_id)) invalid();

  const tally = new Map();
  let passed = 0;
  // Project only fields used to display this synthetic example. The original local file is untouched.
  const safeRows = results.map(row => {
    if (!record(row) || !PHASES.has(row.phase) || !label(row.test) || typeof row.passed !== 'boolean' || (row.latency_ms != null && (!number(row.latency_ms) || row.latency_ms > 86400000))) invalid();
    const phase = tally.get(row.phase) || {passed: 0, total: 0, sum: 0, measured: 0};
    phase.total++;
    if (row.passed) { phase.passed++; passed++; }
    if (row.latency_ms) { phase.sum += row.latency_ms; phase.measured++; }
    tally.set(row.phase, phase);
    return {phase: row.phase, test: row.test, passed: row.passed, latency_ms: row.latency_ms ?? null};
  });
  if (passed !== meta.total_passed || Object.keys(phase_scores).length !== tally.size) invalid();
  const phaseScores = {};
  for (const [name, reported] of Object.entries(phase_scores)) {
    const expected = tally.get(name);
    if (!expected || !record(reported) || reported.passed !== expected.passed || reported.total !== expected.total || !rateMatches(reported.rate, expected.passed, expected.total) || !integer(reported.avg_latency_ms, 86400000) || reported.avg_latency_ms !== (expected.measured ? Math.trunc(expected.sum / expected.measured) : 0)) invalid();
    phaseScores[name] = {passed: expected.passed, total: expected.total, rate: reported.rate, avg_latency_ms: reported.avg_latency_ms};
  }
  return {
    meta: {pass_rate: meta.pass_rate, total_tests: results.length, total_passed: passed, timestamp: meta.timestamp},
    phase_scores: phaseScores,
    results: safeRows,
  };
}
