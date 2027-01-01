import assert from "node:assert/strict";
import fs from "node:fs";
import test from "node:test";

import { COMPLIANCE_FRAMEWORKS, complianceCoverageNote, describeComplianceCoverage } from "./complianceCoverage.mjs";

const badges = (status) => Object.fromEntries(describeComplianceCoverage(status).map((row) => [row.label, row.badge]));

test("nothing is claimed before the engine answers", () => {
  for (const status of [null, undefined, {}, { compliance_rule_counts: [] }, { compliance_frameworks: ["HIPAA"] }]) {
    assert.deepEqual(new Set(Object.values(badges(status))), new Set(["UNVERIFIED"]));
    assert.match(complianceCoverageNote(status), /^Not checked/);
  }
});

test("only frameworks with engine rules show a rule count", () => {
  assert.deepEqual(badges({ compliance_rule_counts: { "CIS Benchmarks": 6, "NIST SP 800-53": 1 } }), {
    "CIS Benchmarks": "6 RULES",
    "NIST SP 800-53": "1 RULE",
    "NIST CSF": "NO RULES",
    "DISA STIG": "NO RULES",
    "PCI DSS": "NO RULES",
    HIPAA: "NO RULES",
    "SOC 2": "NO RULES",
  });
});

test("malformed or inherited counts are never shown as coverage", () => {
  const inherited = Object.create({ HIPAA: 9 });
  inherited["CIS Benchmarks"] = "6";
  inherited["PCI DSS"] = -1;
  const shown = badges({ compliance_rule_counts: inherited });
  assert.equal(shown["CIS Benchmarks"], "UNVERIFIED");
  assert.equal(shown["PCI DSS"], "UNVERIFIED");
  assert.equal(shown.HIPAA, "NO RULES");
});

test("the dashboard renders derived coverage and the correct Log4Shell ID", () => {
  const source = fs.readFileSync(new URL("../QueenCalifia_Unified_Command_Dashboard.jsx", import.meta.url), "utf8");
  assert.match(source, /describeComplianceCoverage\(engineStatus\)\.map/);
  assert.doesNotMatch(source, />LOADED</);
  assert.match(source, /cve: "CVE-2021-44228", title: "Log4Shell"/);
  assert.doesNotMatch(source, /CVE-2023-44228/);
  assert.equal(COMPLIANCE_FRAMEWORKS.length, 7);
});
