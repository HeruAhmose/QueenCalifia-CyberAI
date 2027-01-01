// Framework names are the engine's own identifiers (ComplianceFramework in
// engines/vulnerability_engine.py); labels are what the panel shows.
export const COMPLIANCE_FRAMEWORKS = Object.freeze([
  { name: "CIS Benchmarks", label: "CIS Benchmarks" },
  { name: "NIST SP 800-53", label: "NIST SP 800-53" },
  { name: "NIST Cybersecurity Framework", label: "NIST CSF" },
  { name: "DISA STIG", label: "DISA STIG" },
  { name: "PCI DSS", label: "PCI DSS" },
  { name: "HIPAA", label: "HIPAA" },
  { name: "SOC 2", label: "SOC 2" },
]);

const ruleCounts = (status) => {
  const counts = status?.compliance_rule_counts;
  return counts && typeof counts === "object" && !Array.isArray(counts) ? counts : null;
};

/** One row per framework, derived only from what the engine reported. */
export function describeComplianceCoverage(status) {
  const counts = ruleCounts(status);
  return COMPLIANCE_FRAMEWORKS.map(({ name, label }) => {
    if (!counts) return { name, label, state: "unverified", badge: "UNVERIFIED" };
    const count = Object.hasOwn(counts, name) ? counts[name] : 0;
    if (!Number.isInteger(count) || count < 0) {
      return { name, label, state: "unverified", badge: "UNVERIFIED" };
    }
    return count > 0
      ? { name, label, state: "rules", badge: `${count} ${count === 1 ? "RULE" : "RULES"}` }
      : { name, label, state: "none", badge: "NO RULES" };
  });
}

export function complianceCoverageNote(status) {
  return ruleCounts(status)
    ? "Rule counts reported by the engine. A few rules are not full framework coverage or certification."
    : "Not checked. Enter an API key above, then ask the engine which rules it has.";
}
