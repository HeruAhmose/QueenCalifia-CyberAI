// Exhaustive, synthetic labels from python -m scripts.capture_policy_classroom.
// The learner sees only odd hundredths. Even scores stay out of training.
import data from "./policyLabels.json" with { type: "json" };
export const roles = Object.keys(data.rows);
export const rules = data.rules;
export const seed = { viewer: [51], analyst: [55, 99] };
export function reference(role, n) {
  return Number(data.rows[role][n]);
}
export function predict(samples, role, n) {
  const nearest = samples[role].reduce((a, b) => {
    const delta = Math.abs(n - a) - Math.abs(n - b);
    return delta === 0 ? Math.min(a, b) : delta < 0 ? a : b;
  });
  return reference(role, nearest);
}
export function teach(samples, role, n) {
  if (
    !roles.includes(role) ||
    !Number.isInteger(n) ||
    n < 1 ||
    n > 99 ||
    n % 2 === 0 ||
    samples[role].includes(n)
  )
    return samples;
  return { ...samples, [role]: [...samples[role], n] };
}
export function complete() {
  return Object.fromEntries(
    roles.map((role) => [
      role,
      Array.from({ length: 50 }, (_, i) => 2 * i + 1),
    ]),
  );
}
export function evaluate(samples) {
  let matched = 0,
    total = 0;
  for (const role of roles)
    for (let n = 0; n <= 100; n += 2) {
      if (reference(role, n) === predict(samples, role, n)) matched++;
      total++;
    }
  return { matched, total };
}
