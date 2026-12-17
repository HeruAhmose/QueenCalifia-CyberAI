"""Generate labels in an isolated process. No execution, network or credentials."""
import json
import os
from pathlib import Path
from unittest.mock import patch


def labels():
    from sovereignty.action_policy import ActionPolicy
    from sovereignty.schemas import ActionRequest, ModelDecision, ProposedAction

    policy = ActionPolicy()
    rules = ["R2_ROLE_DENIED", "R3_CONFIDENCE_FLOOR", "R7_CONTAINMENT_GATED"]
    rows = {}
    for role in ("viewer", "analyst"):
        indices = []
        for score in range(101):
            proposal = ModelDecision(
                action=ProposedAction.contain_host, confidence=score / 100,
                summary="Isolate dispatch workstation", rationale="Synthetic classroom case",
                targets=["dispatch-demo"],
            )
            request = ActionRequest(decision=proposal, actor_role=role, environment="prod",
                                    dry_run=True, tenant_id="studio")
            result = policy.evaluate(request)
            index = rules.index(result.policy_rule)
            assert result.allowed == result.requires_approval == (index == 2)
            indices.append(str(index))
        rows[role] = "".join(indices)
    return dict(rules=rules, rows=rows)


if __name__ == "__main__":
    path = Path(__file__).resolve().parents[1] / "frontend/src/components/policyLabels.json"
    with patch.dict(os.environ, {"QC_CONTAINMENT_MODE": "approval"}, clear=True):
        path.write_text(json.dumps(labels(), indent=2) + "\n", encoding="utf-8")
