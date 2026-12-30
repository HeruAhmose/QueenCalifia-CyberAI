"""QC OS — Conversation Routes v4.2.1"""
from __future__ import annotations
import uuid
from flask import Blueprint, jsonify, request, current_app
from core.auth import require_api_permissions
from .hardening import process_message
from .session_boundary import SessionOwnershipError
from .memory_view import load_active_memories

conversation_bp = Blueprint("conversation", __name__)


@conversation_bp.post("/")
@require_api_permissions("read", "write")
def chat():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "JSON object is required"}), 400
    if not isinstance(payload.get("message"), str):
        return jsonify({"error": "message must be a string"}), 400
    message = payload["message"].strip()
    for field in ("session_id", "user_id"):
        if field in payload and (not isinstance(payload[field], str) or not payload[field].strip()):
            return jsonify({"error": f"{field} must be a nonblank string"}), 400
    session_id = payload.get("session_id") or str(uuid.uuid4())
    user_id = payload.get("user_id") or "anonymous"
    mode = payload.get("mode", "cyber")
    s = current_app.config["settings"]

    if not message:
        return jsonify({"error": "message is required"}), 400
    if len(message) > s.max_message_chars:
        return jsonify({"error": f"message exceeds {s.max_message_chars} characters"}), 400
    if mode not in ("cyber", "research", "lab"):
        return jsonify({"error": "mode must be cyber, research, or lab"}), 400

    try:
        result = process_message(db_path=s.db_path, message=message,
                                 user_id=user_id, session_id=session_id, mode=mode)
    except SessionOwnershipError:
        return jsonify({"error": "session is not available for this subject"}), 409
    return jsonify(result)


@conversation_bp.get("/memories")
@require_api_permissions("read")
def get_memories():
    user_id = request.args.get("user_id", "anonymous")
    s = current_app.config["settings"]
    return jsonify({"memories": load_active_memories(s.db_path, user_id, 20)})
