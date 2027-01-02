/**
 * Convert a live metric pair into a finite display percentage.
 * Missing denominators represent no data, never an arithmetic result.
 */
export function boundedPercent(value, maximum) {
  const numericValue = Number(value);
  const numericMaximum = Number(maximum);

  if (
    !Number.isFinite(numericValue) ||
    !Number.isFinite(numericMaximum) ||
    numericMaximum <= 0
  ) {
    return 0;
  }

  return Math.min(100, Math.max(0, (numericValue / numericMaximum) * 100));
}

/**
 * A dashboard zero is meaningful only after current, authenticated observations.
 * This is a scoped heuristic for returned records, never a security guarantee.
 */
const count = (value) => Number.isSafeInteger(value) && value >= 0;
const severity = new Set(["LOW", "MEDIUM", "HIGH", "CRITICAL"]);
export const unknownOverviewEvidence = (criticalCount = null) => ({
  available: false,
  score: null,
  label: "NOT EVALUATED",
  tone: "neutral",
  criticalCount,
});

export function currentDashboardRequest(requestId, latestId, requestedAuth, currentAuth) {
  return requestId === latestId &&
    requestedAuth.apiKey === currentAuth.apiKey &&
    requestedAuth.adminKey === currentAuth.adminKey;
}

export function evaluateOverviewEvidence({
  authorized,
  allRequestsFulfilled,
  meshResponse,
  predictionsResponse,
  incidentsResponse,
  predictorStatusResponse,
  telemetryStatusResponse,
  now = Date.now(),
}) {
  if (!authorized) return unknownOverviewEvidence();

  const records = incidentsResponse?.data;
  const incidentRecordsValid = incidentsResponse?.success === true &&
    Array.isArray(records) && records.every((record) => severity.has(record?.severity) &&
      typeof record.incident_id === "string" && typeof record.title === "string");
  const incidentsValid = incidentRecordsValid &&
    count(incidentsResponse?.count) && incidentsResponse.count === records.length;
  const criticalCount = incidentRecordsValid
    ? records.filter((record) => record.severity === "CRITICAL").length
    : null;
  if (!allRequestsFulfilled || !incidentsValid) return unknownOverviewEvidence(criticalCount);

  const mesh = meshResponse?.data;
  const topology = mesh?.topology;
  const observations = mesh?.statistics;
  const threats = mesh?.threat_posture;
  const observedTime = typeof mesh?.timestamp === "string" ? Date.parse(mesh.timestamp) : NaN;
  // Dashboard refresh is 15s. Do not present a score for stale or future-dated data.
  const timestampCurrent = Number.isFinite(now) && Number.isFinite(observedTime) &&
    now - observedTime >= -5000 && now - observedTime <= 60000;
  const meshValid = meshResponse?.success === true &&
    typeof mesh?.mesh_id === "string" && mesh.mesh_id.length > 0 && mesh.mesh_id !== "unavailable" &&
    timestampCurrent && count(topology?.total_nodes) && topology.total_nodes > 0 &&
    count(topology?.active_nodes) && topology.active_nodes > 0 &&
    topology.active_nodes <= topology.total_nodes &&
    count(observations?.events_ingested) && observations.events_ingested > 0 &&
    count(observations?.threats_detected) && count(observations?.mesh_heals) &&
    count(topology?.healthy_circuits) && count(topology?.total_circuits) &&
    topology.healthy_circuits <= topology.total_circuits &&
    count(threats?.active_attack_chains) && count(threats?.ips_blocked) && count(threats?.iocs_active);

  const predictions = predictionsResponse?.predictions;
  const predictionsValid = Array.isArray(predictions) &&
    predictions.every((p) => typeof p?.confidence === "number" &&
      Number.isFinite(p.confidence) && p.confidence >= 0 && p.confidence <= 1 &&
      typeof p.prediction_id === "string" && typeof p.title === "string" &&
      typeof p.category === "string" && Number.isFinite(p.risk_score));
  const snapshotValid = count(predictorStatusResponse?.active_predictions?.total) &&
    predictorStatusResponse.active_predictions.total === predictions?.length &&
    count(telemetryStatusResponse?.statistics?.signals_generated);
  if (!meshValid || !predictionsValid || !snapshotValid) return unknownOverviewEvidence(criticalCount);

  const highPredictions = predictions.filter((p) => p.confidence > 0.7).length;
  const score = Math.max(0, Math.min(100, Math.round(100 - (
    threats.active_attack_chains * 15 + criticalCount * 10 + highPredictions * 8
  ))));
  return {
    available: true, score, criticalCount,
    label: score === 100 ? "NO SCORED FLAGS" : score >= 80 ? "LOW OBSERVED SIGNAL" : score >= 50 ? "ELEVATED" : "CRITICAL",
    tone: score >= 80 ? "green" : score >= 50 ? "amber" : "red",
  };
}

/**
 * Why the overview has no score, in the order a person can act on it.
 * "no_events" requires a complete, current, valid reply that reports zero ingested events.
 */
export function overviewConnection({ authorized, results = [], evidence, meshResponse, now = Date.now() }) {
  if (!authorized) return "signed_out";
  if (evidence?.available) return "ready";
  if (!results.length) return "checking";
  const failures = results.filter((item) => item.status === "rejected")
    .map((item) => String(item.reason?.message || item.reason || ""));
  if (failures.some((message) => /rate_limited|HTTP 429/.test(message))) return "limited";
  if (failures.some((message) => /unauthori[sz]ed|forbidden|HTTP 40[13]|invalid.*key|api key/i.test(message))) return "refused";
  if (failures.length === results.length) return "unreachable";
  const mesh = meshResponse?.data;
  const age = now - Date.parse(mesh?.timestamp);
  if (!failures.length && meshResponse?.success === true && age >= -5000 && age <= 60000 &&
      count(mesh?.topology?.total_nodes) && mesh.topology.total_nodes > 0 &&
      mesh?.statistics?.events_ingested === 0) return "no_events";
  return "incomplete";
}

export function overviewHeadline(evidence) {
  if (count(evidence?.criticalCount) && evidence.criticalCount > 0)
    return { text: `${evidence.criticalCount} CRITICAL RECORDS${evidence.available ? "" : " (PARTIAL)"}`, tone: "red" };
  if (evidence?.available) return { text: "NO CRITICAL RECORDS", tone: "neutral" };
  return { text: "THREAT STATUS UNKNOWN", tone: "neutral" };
}

/** True when a URL points at the computer the browser is running on. */
export function isLoopbackUrl(url) {
  try {
    return /^(localhost|127(\.\d{1,3}){3}|\[::1\])$/.test(new URL(url).hostname);
  } catch {
    return false;
  }
}
