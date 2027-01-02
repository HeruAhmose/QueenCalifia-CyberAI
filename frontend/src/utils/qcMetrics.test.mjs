import assert from "node:assert/strict";
import test from "node:test";

import { boundedPercent, currentDashboardRequest, evaluateOverviewEvidence, overviewConnection, isLoopbackUrl, overviewHeadline, unknownOverviewEvidence } from "./qcMetrics.js";

test("boundedPercent treats a missing denominator as no data", () => {
  assert.equal(boundedPercent(0, 0), 0);
  assert.equal(boundedPercent(4, undefined), 0);
});

test("boundedPercent returns a finite percentage within display bounds", () => {
  assert.equal(boundedPercent(3, 4), 75);
  assert.equal(boundedPercent(6, 4), 100);
  assert.equal(boundedPercent(-1, 4), 0);
  assert.equal(Number.isFinite(boundedPercent(0, 0)), true);
});

// This shared CI frontend test entrypoint also qualifies local imported report metrics.
import "../panels/trainingReport.test.mjs";

// The shared frontend CI entrypoint also verifies the synthetic Classroom contract.
import "../components/classifier.test.mjs";

const now = Date.parse("2026-12-28T23:00:00Z");
const fixture = () => ({
  authorized: true,
  allRequestsFulfilled: true,
  now,
  meshResponse: {
    success: true,
    data: {
      mesh_id: "fixture-only",
      timestamp: new Date(now - 1000).toISOString(),
      topology: { total_nodes: 2, active_nodes: 2, healthy_circuits: 1, total_circuits: 1 },
      statistics: { events_ingested: 24, threats_detected: 0, mesh_heals: 0 },
      threat_posture: { active_attack_chains: 0, ips_blocked: 0, iocs_active: 0 },
    },
  },
  predictionsResponse: { predictions: [] },
  incidentsResponse: { success: true, count: 0, data: [] },
  predictorStatusResponse: { active_predictions: { total: 0 } },
  telemetryStatusResponse: { statistics: { signals_generated: 0 } },
});
const observedIncident = (severity) => ({ incident_id: "fixture", title: "Fixture", severity });
const observedPrediction = (confidence) => ({
  prediction_id: "fixture", title: "Fixture", category: "fixture", confidence, risk_score: 1,
});

test("authenticated current meaningful telemetry preserves real observed zero flags and a bounded 100 score", () => {
  const actual = evaluateOverviewEvidence(fixture());
  assert.equal(actual.available, true);
  assert.equal(actual.score, 100);
  assert.equal(actual.label, "NO SCORED FLAGS");
  assert.equal(overviewHeadline(actual).text, "NO CRITICAL RECORDS");
});

for (const [name, corrupt] of [
  ["unauthenticated", f => { f.authorized = false; }],
  ["partial requests", f => { f.allRequestsFulfilled = false; }],
  ["missing mesh", f => { f.meshResponse = null; }],
  ["empty fulfilled mesh", f => { f.meshResponse = {}; }],
  ["unsuccessful mesh", f => { f.meshResponse.success = false; }],
  ["zero active nodes", f => { f.meshResponse.data.topology.active_nodes = 0; }],
  ["zero observed events", f => { f.meshResponse.data.statistics.events_ingested = 0; }],
  ["stale timestamp", f => { f.meshResponse.data.timestamp = new Date(now - 60001).toISOString(); }],
  ["future timestamp", f => { f.meshResponse.data.timestamp = new Date(now + 5001).toISOString(); }],
  ["missing timestamp", f => { delete f.meshResponse.data.timestamp; }],
  ["negative attack count", f => { f.meshResponse.data.threat_posture.active_attack_chains = -1; }],
  ["string attack count", f => { f.meshResponse.data.threat_posture.active_attack_chains = "0"; }],
  ["bad topology", f => { f.meshResponse.data.topology.active_nodes = 3; }],
  ["missing predictions", f => { f.predictionsResponse = {}; }],
  ["invalid prediction", f => { f.predictionsResponse.predictions = [{ confidence: 0 }]; }],
  ["out of range confidence", f => { f.predictionsResponse.predictions = [observedPrediction(2)]; }],
  ["missing incidents", f => { f.incidentsResponse = {}; }],
  ["malformed incident", f => { f.incidentsResponse.data = [null]; f.incidentsResponse.count = 1; }],
  ["truncated incidents", f => { f.incidentsResponse.count = 2; }],
  ["missing snapshot predictor", f => { f.predictorStatusResponse = {}; }],
  ["inconsistent predictor count", f => { f.predictorStatusResponse.active_predictions.total = 1; }],
  ["missing telemetry counter", f => { f.telemetryStatusResponse = {}; }],
]) {
  test(`overview fails closed for ${name}`, () => {
    const f = fixture();
    corrupt(f);
    const a = evaluateOverviewEvidence(f);
    assert.equal(a.available, false);
    assert.equal(a.score, null);
    assert.equal(a.label, "NOT EVALUATED");
    assert.equal(overviewHeadline(a).text, "THREAT STATUS UNKNOWN");
  });
}
test("valid observed events preserve existing weighted score", () => {
  const f = fixture();
  f.meshResponse.data.threat_posture.active_attack_chains = 2;
  f.incidentsResponse.data = [observedIncident("CRITICAL")];
  f.incidentsResponse.count = 1;
  f.predictionsResponse.predictions = [observedPrediction(.8)];
  f.predictorStatusResponse.active_predictions.total = 1;
  const actual = evaluateOverviewEvidence(f);
  assert.equal(actual.score, 52);
  assert.equal(actual.label, "ELEVATED");
  assert.equal(overviewHeadline(actual).text, "1 CRITICAL RECORDS");
});
test("score clamps below zero without changing valid 100", () => {
  const f = fixture();
  f.meshResponse.data.threat_posture.active_attack_chains = 99;
  assert.equal(evaluateOverviewEvidence(f).score, 0);
});
test("known critical record remains visible as partial without security score", () => {
  const f = fixture();
  f.incidentsResponse.data = [observedIncident("CRITICAL")];
  f.incidentsResponse.count = 2;
  const actual = evaluateOverviewEvidence(f);
  assert.equal(actual.score, null);
  assert.equal(overviewHeadline(actual).text, "1 CRITICAL RECORDS (PARTIAL)");
});
test("unknown initial state never implies clear", () => {
  assert.deepEqual(overviewHeadline(unknownOverviewEvidence()), { text: "THREAT STATUS UNKNOWN", tone: "neutral" });
});
test("late refresh or revoked/replaced credentials cannot publish stale evaluation", () => {
  const auth = { apiKey: "fixture-only", adminKey: "" };
  assert.equal(currentDashboardRequest(2, 2, auth, {...auth}), true);
  assert.equal(currentDashboardRequest(1, 2, auth, {...auth}), false);
  assert.equal(currentDashboardRequest(2, 2, auth, {apiKey:"",adminKey:""}), false);
  assert.equal(currentDashboardRequest(2, 2, auth, {apiKey:"different",adminKey:""}), false);
  assert.equal(currentDashboardRequest(2, 2, auth, {apiKey:"fixture-only",adminKey:"changed"}), false);
});

test("connection state names the real reason and never turns missing data into a clear result", () => {
  const now = Date.parse("2027-01-01T00:00:10Z");
  const mesh = (events, nodes = 3, timestamp = "2027-01-01T00:00:00Z") =>
    ({ success: true, data: { timestamp, topology: { total_nodes: nodes }, statistics: { events_ingested: events } } });
  const ok = { status: "fulfilled" };
  const bad = (message) => ({ status: "rejected", reason: new Error(message) });
  const state = (extra) => overviewConnection({ authorized: true, results: [ok, ok], evidence: unknownOverviewEvidence(), meshResponse: mesh(0), now, ...extra });
  assert.equal(state({ authorized: false }), "signed_out");
  assert.equal(state({ results: [] }), "checking");
  assert.equal(state({}), "no_events");
  assert.equal(state({ evidence: { available: true } }), "ready");
  assert.equal(state({ results: [ok, bad("rate_limited")] }), "limited");
  assert.equal(state({ results: [ok, bad("unauthorized")] }), "refused");
  assert.equal(state({ results: [bad("Failed to fetch"), bad("Failed to fetch")] }), "unreachable");
  for (const meshResponse of [mesh(5), mesh(0, 0), mesh(undefined), mesh(0, 3, "2026-12-31T23:00:00Z"), mesh(0, 3, "bad"), null])
    assert.equal(state({ meshResponse }), "incomplete");
  assert.equal(state({ results: [ok, bad("HTTP 500")] }), "incomplete");
});

test("only a loopback backend may be described as this computer", () => {
  for (const url of ["http://127.0.0.1:5050", "http://localhost:3000", "http://[::1]:5050"]) assert.equal(isLoopbackUrl(url), true, url);
  for (const url of ["https://qc.tamerian-materials.com", "https://127.0.0.1.example.com", "https://localhost.example.com", "http://192.168.1.5", "", null])
    assert.equal(isLoopbackUrl(url), false, String(url));
});
