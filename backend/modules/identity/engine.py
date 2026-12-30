"""
QC OS — Identity Core Engine v4.3
==================================
Real implementation of:
- Memory proposals across 4 lanes (personal, cyber, market, persona)
- Reflection proposals from conversation + telemetry
- Persona rule proposals
- Weekly self-notes
- Learning cycle (biomimetic sense → interpret → propose)
- Persona state aggregation

Public traffic never directly rewrites QC. Everything enters as proposals.
Admin approval creates durable identity changes.
"""
from __future__ import annotations

from core.database import get_db, utc_now, audit, log_event, json_dumps
from . import store
import os
import math

VALID_LANES = store.VALID_LANES


# ═══════════════════════════════════════════════════════════════
#  PROPOSALS (CRUD across all 4 memory lanes)
# ═══════════════════════════════════════════════════════════════

def create_proposal(db_path, lane: str, kind: str, content: str,
                    score: float = 0.5, source: str | None = None) -> dict:
    if isinstance(score, bool) or not isinstance(score, (int, float)) or not math.isfinite(score) or not 0 <= score <= 1:
        raise ValueError("score must be a finite number in [0,1]")
    if source == "learning_cycle":
        existing = next((p for p in store.list_proposals(db_path, status="pending", lane=lane)
                         if p["kind"] == kind and p["content"] == content and p["source"] == source), None)
        if existing:
            return {"id": existing["id"], "lane": lane, "kind": kind, "status": existing["status"], "created": False}
    proposal = store.create_proposal(db_path, lane, kind, content, score=score, source=source)
    audit(db_path, "identity_proposal_create", "system", str(proposal["id"]),
          {"lane": lane, "kind": kind, "score": score})
    return {"id": proposal["id"], "lane": proposal["lane"], "kind": proposal["kind"], "status": proposal["status"], "created": True}


def list_pending(db_path, lane: str | None = None) -> list[dict]:
    return store.list_proposals(db_path, status="pending", lane=lane)


def approve_proposal(db_path, proposal_id: int) -> dict:
    row = store.promote_proposal_to_memory(db_path, proposal_id)
    audit(db_path, "identity_proposal_approve", "admin", str(proposal_id),
          {"lane": row["lane"], "kind": row["kind"]})
    return {"id": proposal_id, "status": "approved", "lane": row["lane"]}


def reject_proposal(db_path, proposal_id: int) -> dict:
    row = store.set_proposal_status(db_path, proposal_id, "rejected")
    audit(db_path, "identity_proposal_reject", "admin", str(proposal_id),
          {"lane": row["lane"], "kind": row["kind"]})
    return {"id": proposal_id, "status": "rejected", "lane": row["lane"]}


# ═══════════════════════════════════════════════════════════════
#  REFLECTIONS
# ═══════════════════════════════════════════════════════════════

def create_reflection(db_path, content: str, source: str | None = None) -> dict:
    reflection = store.create_reflection(db_path, content, source=source)
    audit(db_path, "reflection_create", "system", str(reflection["id"]), {"source": source})
    return {"id": reflection["id"], "status": reflection["status"]}


def list_pending_reflections(db_path) -> list[dict]:
    return store.list_reflections(db_path, status="pending")


def approve_reflection(db_path, rid: int) -> dict:
    store.set_reflection_status(db_path, rid, "approved")
    audit(db_path, "reflection_approve", "admin", str(rid), {})
    return {"id": rid, "status": "approved"}


def reject_reflection(db_path, rid: int) -> dict:
    store.set_reflection_status(db_path, rid, "rejected")
    return {"id": rid, "status": "rejected"}


# ═══════════════════════════════════════════════════════════════
#  PERSONA RULES
# ═══════════════════════════════════════════════════════════════

def create_persona_rule(db_path, rule_text: str) -> dict:
    rule = store.create_persona_rule(db_path, rule_text)
    audit(db_path, "persona_rule_create", "system", str(rule["id"]), {})
    return {"id": rule["id"], "status": rule["status"]}


def list_pending_rules(db_path) -> list[dict]:
    return store.list_persona_rules(db_path, status="pending")


def list_approved_rules(db_path) -> list[dict]:
    return store.list_persona_rules(db_path, status="approved")


def approve_rule(db_path, rid: int) -> dict:
    row = store.set_persona_rule_status(db_path, rid, "approved")
    audit(db_path, "persona_rule_approve", "admin", str(rid), {"rule": row["rule_text"]})
    return {"id": rid, "status": "approved"}


def reject_rule(db_path, rid: int) -> dict:
    store.set_persona_rule_status(db_path, rid, "rejected")
    return {"id": rid, "status": "rejected"}


# ═══════════════════════════════════════════════════════════════
#  SELF-NOTES
# ═══════════════════════════════════════════════════════════════

def create_self_note(db_path, note_text: str, period: str | None = None) -> dict:
    note = store.create_self_note(db_path, note_text, period=period)
    return {"id": note["id"], "status": note["status"]}


def list_pending_notes(db_path) -> list[dict]:
    return store.list_self_notes(db_path, status="pending")


def approve_note(db_path, nid: int) -> dict:
    store.set_self_note_status(db_path, nid, "approved")
    return {"id": nid, "status": "approved"}


def reject_note(db_path, nid: int) -> dict:
    store.set_self_note_status(db_path, nid, "rejected")
    return {"id": nid, "status": "rejected"}


# ═══════════════════════════════════════════════════════════════
#  PERSONA STATE (aggregated view)
# ═══════════════════════════════════════════════════════════════

def get_persona_state(db_path) -> dict:
    with get_db(db_path) as c:
        approved_rules = [
            {"id": r["id"], "rule_text": r["rule_text"], "created_at": r["created_at"]}
            for r in store.list_persona_rules(db_path, status="approved")
        ]
        approved_notes = len(store.list_self_notes(db_path, status="approved"))
        lane_memories = store.get_memory_lanes(db_path)
        lane_counts = {lane: len(items) for lane, items in lane_memories.items()}
        pending_total = len(store.list_proposals(db_path, status="pending"))
        pending_total += len(store.list_reflections(db_path, status="pending"))
        pending_total += len(store.list_persona_rules(db_path, status="pending"))
        pending_total += len(store.list_self_notes(db_path, status="pending"))
        latest_note = c.execute(
            "SELECT note_text, created_at FROM identity_self_notes WHERE status='approved' ORDER BY id DESC LIMIT 1"
        ).fetchone()

    # Preserve the legacy response field as a configuration alias. This
    # read projection is not a scheduler heartbeat, authorization, or run receipt.
    configured = os.environ.get("QC_AUTO_LEARNING_ENABLED", "1") == "1"
    return {
        "identity_summary": "Queen Califia: sovereign cybersecurity intelligence, market-aware, self-reflective.",
        "approved_rules": approved_rules,
        "approved_rules_count": len(approved_rules),
        "approved_notes_count": approved_notes,
        "memory_lanes": lane_counts,
        "memory_lane_items": lane_memories,
        "pending_items": pending_total,
        "latest_approved_note": dict(latest_note) if latest_note else None,
        "mode": "stable",
        "learning_enabled": configured,
        "automatic_proposal_cycle_configured": configured,
        "learning_runtime_verified": False,
        "state_read_triggers_cycle": False,
        "learning_scope": "reviewed proposals; configuration only; scheduler execution not verified here; no model training or autonomous promotion implied",
        "storage_contract": store.storage_contract(),
    }


# ═══════════════════════════════════════════════════════════════
#  LEARNING CYCLE (biomimetic sense → interpret → propose)
# ═══════════════════════════════════════════════════════════════

def _cycle_audit(c, now, event_type, actor, target, detail):
    c.execute("INSERT INTO audit_log (event_type,actor,target,detail_json,created_at) VALUES (?,?,?,?,?)",
              (event_type,actor,target,json_dumps(detail) if detail else None,now))


def _cycle_pending_proposal(c, now, lane, kind, content, score):
    existing = c.execute(
        "SELECT id FROM identity_proposals WHERE lane=? AND kind=? AND content=? AND source='learning_cycle' AND status='pending'",
        (lane,kind,content),
    ).fetchone()
    if existing:
        return 0
    cur = c.execute(
        "INSERT INTO identity_proposals (lane,kind,content,score,source,status,created_at) VALUES (?,?,?,?,'learning_cycle','pending',?)",
        (lane,kind,content,score,now),
    )
    _cycle_audit(c,now,"identity_proposal_create","system",str(cur.lastrowid),
                 {"lane":lane,"kind":kind,"score":score})
    return 1


def _run_learning_cycle_transaction(c, now) -> dict:
    """Generate pending evidence and audit within the caller's one transaction."""
    generated = {"proposals":0,"reflections":0,"rules":0,"self_notes":0}
    # Shared identity receives aggregate counts, never raw conversation text.
    recent_turns = c.execute("SELECT role FROM turns ORDER BY id DESC LIMIT 30").fetchall()
    market_data = c.execute("SELECT symbol FROM market_snapshots ORDER BY id DESC LIMIT 20").fetchall()
    forecast_data = c.execute("SELECT run_type FROM forecast_runs WHERE status='completed' ORDER BY id DESC LIMIT 10").fetchall()
    recent_events = c.execute("SELECT id FROM audit_log ORDER BY id DESC LIMIT 20").fetchall()
    turn_count, market_count, forecast_count, event_count = map(len,(recent_turns,market_data,forecast_data,recent_events))
    user_count = sum(t["role"] == "user" for t in recent_turns)
    if user_count >= 3:
        generated["proposals"] += _cycle_pending_proposal(
            c,now,"personal","aggregate_activity",
            f"Observed {user_count} recent user turns; personal content not retained by this cycle.",0.5)
    symbols_seen = sorted(set(m["symbol"] for m in market_data))
    if symbols_seen:
        generated["proposals"] += _cycle_pending_proposal(
            c,now,"market","watched_symbols",f"Recently queried symbols: {', '.join(symbols_seen[:8])}",0.55)
    if forecast_data:
        types_used = sorted(set(f["run_type"] for f in forecast_data))
        generated["proposals"] += _cycle_pending_proposal(
            c,now,"market","forecast_patterns",f"Forecast types used: {', '.join(types_used)}",0.5)
    reflection = f"Learning cycle at {now}. Analyzed {turn_count} recent turns, {market_count} market snapshots, {forecast_count} forecast runs. "
    if user_count:
        reflection += "Personal conversation text excluded from global reflection. "
    if symbols_seen:
        reflection += f"Active market symbols: {', '.join(symbols_seen[:5])}. "
    reflection += "All proposed changes require admin review."
    cur = c.execute("INSERT INTO identity_reflections (content,source,status,created_at) VALUES (?,'learning_cycle','pending',?)",(reflection,now))
    _cycle_audit(c,now,"reflection_create","system",str(cur.lastrowid),{"source":"learning_cycle"})
    generated["reflections"] = 1
    if turn_count >= 10:
        text="Prioritize context-rich responses with reviewed evidence and known limitations."
        cur=c.execute("INSERT INTO identity_persona_rules (rule_text,status,created_at) VALUES (?,'pending',?)",(text,now))
        _cycle_audit(c,now,"persona_rule_create","system",str(cur.lastrowid),{})
        generated["rules"] = 1
    note=f"Weekly self-note ({now}): {turn_count} conversation turns processed, {market_count} market data points ingested, {forecast_count} forecasts run, {event_count} system events logged. All proposals require admin approval."
    c.execute("INSERT INTO identity_self_notes (note_text,status,period,created_at) VALUES (?,'pending','weekly',?)",(note,now))
    generated["self_notes"] = 1
    _cycle_audit(c,now,"learning_cycle","system",None,generated)
    c.execute("INSERT INTO telemetry_events (category,kind,subject,payload_json,created_at) VALUES ('identity','learning_cycle','run',?,?)",(json_dumps(generated),now))
    return {"ok":True,"run_at":now,"generated":generated,"sensed":{
        "conversation_turns":turn_count,"market_snapshots":market_count,
        "forecast_runs":forecast_count,"audit_events":event_count}}


def run_learning_cycle(db_path) -> dict:
    """Run a reviewed-proposal cycle atomically; exceptions roll back all writes."""
    with get_db(db_path) as c:
        c.execute("BEGIN IMMEDIATE")
        return _run_learning_cycle_transaction(c,utc_now())


def run_learning_cycle_if_due(db_path) -> dict:
    """
    Run the identity learning cycle quietly when the configured interval has elapsed.

    This is called by the independently configured background autonomy loop,
    not by the identity-state GET projection. Its configuration is not a
    verified runtime heartbeat or production authorization.

    Uses a SQLite BEGIN IMMEDIATE + ``identity_cycle_gate`` row (or the canonical
    PostgreSQL transaction lock) so concurrent scheduling callers cannot all
    pass the throttle before ``audit_log`` commits.
    """
    from datetime import datetime, timezone, timedelta

    enabled = os.environ.get("QC_AUTO_LEARNING_ENABLED", "1") == "1"
    if not enabled:
        return {"ok": True, "skipped": True, "reason": "disabled"}

    interval_minutes = max(15, int(os.environ.get("QC_AUTO_LEARNING_INTERVAL_MINUTES", "180")))
    now_utc = datetime.now(timezone.utc)
    now_str = utc_now()

    with get_db(db_path) as c:
        c.execute("BEGIN IMMEDIATE")
        c.execute(
            """
            CREATE TABLE IF NOT EXISTS identity_cycle_gate (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                last_auto_at TEXT NOT NULL
            )
            """
        )
        row = c.execute("SELECT last_auto_at FROM identity_cycle_gate WHERE id = 1").fetchone()
        if row and row["last_auto_at"]:
            try:
                prev = datetime.fromisoformat(str(row["last_auto_at"]).replace("Z", "+00:00"))
                if now_utc - prev < timedelta(minutes=interval_minutes):
                    c.commit()
                    return {"ok": True, "skipped": True, "reason": "interval_not_elapsed"}
            except Exception:
                pass
        # Reservation, pending evidence, audit, and successful throttle are one
        # transaction. An exception/abrupt exit leaves all prior state intact.
        result = _run_learning_cycle_transaction(c, now_str)
        c.execute(
            "INSERT OR REPLACE INTO identity_cycle_gate (id, last_auto_at) VALUES (1, ?)",
            (now_str,),
        )
        _cycle_audit(c,now_str,"learning_cycle_auto","system",None,{"interval_minutes":interval_minutes})
        return result
