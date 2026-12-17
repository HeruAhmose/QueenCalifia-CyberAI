"""Regenerate the public example from local code with python -m scripts.capture_public_replay.

Only synthetic in-memory inputs. No executor, storage, network or service startup.
"""
import json
from pathlib import Path
from unittest.mock import patch

from backend.modules.conversation.engine import _detect_intent, _local_reply
from sovereignty.action_policy import ActionPolicy
from sovereignty.audit_chain import AuditChain
from sovereignty.schemas import ActionRequest, ModelDecision, ProposedAction


def capture():
    dialogue = []
    for message in ("Hello", "What do you remember?"):
        dialogue.append({
            "prompt": message,
            "intent": _detect_intent(message, "cyber"),
            "reply": _local_reply(message, "cyber", [], []),
        })

    records = []
    original, copy = AuditChain(), AuditChain()
    for role, score in (("viewer", .96), ("analyst", .91), ("analyst", .92), ("analyst", .96)):
        proposal = ModelDecision(
            action=ProposedAction.contain_host, confidence=score,
            summary="Isolate dispatch workstation", rationale="Synthetic example only",
            targets=["dispatch-demo"],
        )
        req = ActionRequest(decision=proposal, actor_role=role, environment="prod",
                            dry_run=True, tenant_id="studio")
        result = ActionPolicy().evaluate(req)
        row = dict(role=role, confidence=score, rule=result.policy_rule,
                   allowed=result.allowed, approval=result.requires_approval)
        records.append(row)
        original.append(row.copy())
        copy.append(row.copy())
    assert [r["rule"] for r in records] == [
        "R2_ROLE_DENIED", "R3_CONFIDENCE_FLOOR", "R7_CONTAINMENT_GATED", "R7_CONTAINMENT_GATED",
    ]
    assert [r["approval"] for r in records] == [False, False, True, True]
    assert original.verify() == copy.verify() == (True, None)
    copy.get_entry(1).record["confidence"] = .99
    intact, index = copy.verify()
    assert not intact and index == 1
    assert original.verify() == (True, None)
    return dict(dialogue=dialogue, requests=records, verified=original.length, firstChanged=index+1)


if __name__ == "__main__":
    destination = Path(__file__).resolve().parents[1] / "frontend/src/components/publicReplay.json"
    with patch.dict("os.environ", {"QC_CONTAINMENT_MODE": "approval"}, clear=True):
        destination.write_text(json.dumps(capture(), indent=2) + "\n", encoding="utf-8")
