// Editorial exhibition; no engine or cranial-nerve registry is defined here.
export const REVIEWED_COMMIT = "8207136cb702f210524817ff0aaae41266afcb6e";
export const SOURCE_ROOT = "https://github.com/HeruAhmose/QueenCalifia-CyberAI/blob/" + REVIEWED_COMMIT + "/";
export const PRINCIPLES = [
  {
    "id": "01",
    "movement": "Form",
    "principle": "Structured output enforcement",
    "title": "The Shape of a Decision",
    "description": "A model proposal is data, not authority. A strict decision schema bounds fields and rejects malformed values.",
    "experiment": "Reject a decision with invalid confidence.",
    "source": "sovereignty/schemas.py",
    "testFile": "tests/test_sovereignty.py",
    "test": "test_reject_invalid_confidence",
    "line": 37
  },
  {
    "id": "02",
    "movement": "Form",
    "principle": "Minimum confidence threshold",
    "title": "The Right to Doubt",
    "description": "The policy engine applies environment- and action-specific confidence floors. Confidence does not itself authorize action.",
    "experiment": "Deny low-confidence production containment.",
    "source": "sovereignty/action_policy.py",
    "testFile": "tests/test_sovereignty.py",
    "test": "test_containment_denied_low_confidence_prod",
    "line": 149
  },
  {
    "id": "03",
    "movement": "Authority",
    "principle": "Dual-signature approval",
    "title": "Two Independent Hands",
    "description": "The approval path supports distinct signers for production containment. Signatures bind decision hash and nonce.",
    "experiment": "Reject a request with insufficient signatures.",
    "source": "sovereignty/approvals.py",
    "testFile": "tests/test_sovereignty_v34.py",
    "test": "test_insufficient_signatures_blocked",
    "line": 253
  },
  {
    "id": "04",
    "movement": "Authority",
    "principle": "Audit-first execution",
    "title": "Record Before Action",
    "description": "The executor requires a pre-action audit record before governed dispatch. A record is not proof of a successful real-world outcome.",
    "experiment": "Verify audit-chain ordering before dispatch.",
    "source": "sovereignty/executor.py",
    "testFile": "tests/test_sovereignty_v34.py",
    "test": "test_normal_audit_chain_precedes_dispatch",
    "line": 629
  },
  {
    "id": "05",
    "movement": "Authority",
    "principle": "Dry-run default",
    "title": "The Uncrossed Threshold",
    "description": "Containment defaults to dry-run unless explicitly configured otherwise. A rehearsal is not deployed remediation.",
    "experiment": "Exercise containment dry-run behavior.",
    "source": "sovereignty/schemas.py",
    "testFile": "tests/test_sovereignty.py",
    "test": "test_containment_dry_run_default",
    "line": 250
  },
  {
    "id": "06",
    "movement": "Boundaries",
    "principle": "Prompt-injection defense",
    "title": "The Untrusted Voice",
    "description": "External text is untrusted. Sanitization is a defense layer, not proof against every possible injection.",
    "experiment": "Exercise a known injection pattern.",
    "source": "sovereignty/prompt_guard.py",
    "testFile": "tests/test_sovereignty.py",
    "test": "test_injection_neutralized",
    "line": 332
  },
  {
    "id": "07",
    "movement": "Boundaries",
    "principle": "Deterministic policy override",
    "title": "The Law Above the Model",
    "description": "Server policy evaluates roles, allowlists and scope independently of the model proposal.",
    "experiment": "Reject viewer containment.",
    "source": "sovereignty/action_policy.py",
    "testFile": "tests/test_sovereignty.py",
    "test": "test_viewer_cannot_contain",
    "line": 174
  },
  {
    "id": "08",
    "movement": "Boundaries",
    "principle": "State-machine invariants",
    "title": "The Order of Recovery",
    "description": "Incident transitions follow declared lifecycle rules and evidence constraints.",
    "experiment": "Reject an illegal lifecycle transition.",
    "source": "sovereignty/state_invariants.py",
    "testFile": "tests/test_sovereignty_v33.py",
    "test": "test_new_to_containing_illegal",
    "line": 192
  },
  {
    "id": "09",
    "movement": "Boundaries",
    "principle": "Entropy analysis",
    "title": "Noise Is Not Knowledge",
    "description": "Entropy helps identify suspicious encoded segments. High entropy alone is not a threat verdict.",
    "experiment": "Compare low- and high-entropy segments.",
    "source": "sovereignty/prompt_guard.py",
    "testFile": "tests/test_sovereignty_v33.py",
    "test": "test_high_entropy_segments_detects_blob",
    "line": 402
  },
  {
    "id": "10",
    "movement": "Continuity",
    "principle": "Idempotency guard",
    "title": "One Decision, One Effect",
    "description": "The executor requires an idempotency guard for containment; already-applied effects should not repeat.",
    "experiment": "Reject containment when the guard is absent.",
    "source": "sovereignty/executor.py",
    "testFile": "tests/test_sovereignty_v34.py",
    "test": "test_containment_requires_idempotency_fn",
    "line": 301
  },
  {
    "id": "11",
    "movement": "Continuity",
    "principle": "Post-quantum readiness",
    "title": "Tomorrow's Signature",
    "description": "Approval code exposes a PQ verification hook and hybrid-signature policy. This is not evidence of deployed PQ readiness or independent recovery.",
    "experiment": "Reject a missing PQ signature under hybrid requirements.",
    "source": "sovereignty/approvals.py",
    "testFile": "tests/test_sovereignty_v34.py",
    "test": "test_hybrid_missing_pq",
    "line": 439
  },
  {
    "id": "12",
    "movement": "Continuity",
    "principle": "Hash-chained audit trail",
    "title": "The Unbroken Record",
    "description": "Record and predecessor hashes support tamper detection. Tamper evidence is not immutable storage or independent custody.",
    "experiment": "Detect a modified audit record.",
    "source": "sovereignty/audit_chain.py",
    "testFile": "tests/test_sovereignty_v34.py",
    "test": "test_tampered_record_detected",
    "line": 358
  }
];
export const ART = {
  "generation": "d9a1dc24-7dc9-4067-ba0f-cb3c4a8e9c8f",
  "classification": "AI-generated conceptual architecture; not an operating facility",
  "sourceWidth": 1672,
  "sourceHeight": 941,
  "assets": [
    {
      "name": "hall-desktop.webp",
      "width": 1600,
      "height": 900,
      "bytes": 165432,
      "sha256": "37d3597c1a16031ec8068bd321c52f174eea4b5231c54acfff6e9982fe2eccea"
    },
    {
      "name": "hall-mobile.webp",
      "width": 720,
      "height": 900,
      "bytes": 96952,
      "sha256": "d4b2a9d016e25d73fb4cec08cb56ec096c44df8f5a0533e24dc58cf1dcb3aad4"
    }
  ]
};

// Movement environments are editorial concept art, not photographs of operating facilities.
export const MOVEMENT_ART = {
  "Form": {
    "name": "form.webp",
    "title": "The Observatory of Form",
    "alt": "Imagined bronze precision instrument beneath an immense midnight-blue observatory dome",
    "generation": "29664e45-7091-4dd4-ab5f-d58447cae93b",
    "sourceWidth": 1672,
    "sourceHeight": 941,
    "sourceSha256": "4de236e08ed1935b2f0ab25dbb943f45dabef5158f7c2b537a44e9c2359d0b22",
    "width": 1280,
    "height": 720,
    "bytes": 206062,
    "sha256": "5bfa7585b69c2d87f5b900e7a17b92f6c0271d6b5dabc7cbf2e7a50e7c7a7ef7"
  },
  "Continuity": {
    "name": "continuity.webp",
    "title": "The Archive of Continuity",
    "alt": "Imagined concentric archive of illuminated glass records in a monumental bronze and obsidian hall",
    "generation": "c6f0746e-04d7-493d-84bb-fb610127d756",
    "sourceWidth": 1672,
    "sourceHeight": 941,
    "sourceSha256": "289e38e975b454e6562f39f984a22627fb52083d68d034a87e084f159c30268e",
    "width": 1280,
    "height": 720,
    "bytes": 216554,
    "sha256": "b6714d0cf6cf80190c47492bc369a435055f5da0b6cd9d8f4c1f749172323a27"
  }
};
