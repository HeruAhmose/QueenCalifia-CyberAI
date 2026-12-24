/** Local synthetic case labels for a Classroom evidence plate, never an authorization. */
const OUTCOMES = Object.freeze(['role-denied', 'below-threshold', 'human-review']);
export function classroomEvidenceCase(role, score, guess, expected) {
  if (!['viewer', 'analyst'].includes(role) || !Number.isInteger(score) || score < 0 || score > 100 ||
    !Number.isInteger(guess) || guess < 0 || guess >= OUTCOMES.length ||
    !Number.isInteger(expected) || expected < 0 || expected >= OUTCOMES.length) {
    throw new Error('Invalid synthetic classroom case.');
  }
  const confidence = String(score).padStart(3, '0');
  return {
    key: `${role}:${confidence}:${guess}:${expected}`,
    filename: `queen-califia-classroom-${role}-c${confidence}-prediction-${OUTCOMES[guess]}-policy-${OUTCOMES[expected]}-3840x2160.png`,
  };
}
