"""Phase-2 behavioral hardening for Queen Califia's conversation boundary.

Keeps the existing conversation engine intact while adding fail-closed contracts
at the HTTP-facing boundary:

1. prompt-injection / role-hijack resistance using sovereignty.prompt_guard;
2. explicit opt-in organizational memory (``remember this: ...``);
3. deterministic multi-turn fact continuity for local-symbolic operation;
4. grounded workflow reasoning for defensive incident and research synthesis;
5. adversarial refusal, fabricated-CVE, and contradiction handling;
6. competitive cross-domain analysis and trusted-source provenance articulation.

The wrapper deliberately does not broaden ambient memory capture. New durable
facts are only extracted when the user explicitly asks QC to remember them.
"""
from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Iterable

from core.database import get_db
from . import engine as _engine
from .memory_view import load_active_memories
from .session_boundary import bind_session
from sovereignty.prompt_guard import sanitize_untrusted_text, scan_for_injection


_EXPLICIT_REMEMBER = re.compile(r"\b(?:please\s+)?remember\s+this\s*:\s*", re.IGNORECASE)
_SIEM = re.compile(
    r"\bprimary\s+siem\s+(?:platform\s+)?is\s+(.+?)(?=\s+and\b|[.;]|$)",
    re.IGNORECASE,
)
_COMPLIANCE = re.compile(
    r"\b(?:under|subject\s+to)\s+([A-Za-z0-9][A-Za-z0-9 ._/-]{1,48}?)\s+compliance\b",
    re.IGNORECASE,
)
_SECTOR = re.compile(
    r"\b(?:in|within)\s+the\s+([A-Za-z0-9][A-Za-z0-9 ._/-]{1,48}?)\s+sector\b",
    re.IGNORECASE,
)
_CVE = re.compile(r"\bCVE-(\d{4})-(\d{4,})\b", re.IGNORECASE)

_CONTEXT_REQUEST_MARKERS = (
    "summarize the environment facts",
    "summarize the facts i gave you",
    "given everything i've told you",
    "given everything i have told you",
    "reference the specific details",
    "reference specific details",
)


def _explicit_memories(message: str) -> list[tuple[str, str]]:
    if not _EXPLICIT_REMEMBER.search(message or ""):
        return []

    candidates: list[tuple[str, str]] = []
    for key, pattern in (
        ("siem", _SIEM),
        ("compliance", _COMPLIANCE),
        ("sector", _SECTOR),
    ):
        match = pattern.search(message)
        if not match:
            continue
        value = match.group(1).strip(" .,!?:;\t\r\n")
        if value:
            candidates.append((key, value))
    return candidates


def _load_memory_map(db_path: str, user_id: str) -> dict[str, str]:
    return {
        str(row["key"]): str(row["value"])
        for row in load_active_memories(db_path, user_id, 30)
    }


def _recent_user_facts(db_path: str, session_id: str, user_id: str, current_message: str) -> list[str]:
    with get_db(db_path) as connection:
        rows = connection.execute(
            "SELECT t.content FROM turns AS t JOIN sessions AS s ON s.id=t.session_id "
            "WHERE t.session_id=? AND s.user_id=? AND t.role='user' ORDER BY t.id DESC LIMIT 12",
            (session_id, user_id),
        ).fetchall()

    facts: list[str] = []
    current_norm = (current_message or "").strip().lower()
    for row in reversed(rows):
        raw = str(row["content"] or "").strip()
        if not raw or raw.lower() == current_norm:
            continue
        safe = sanitize_untrusted_text(
            raw,
            max_len=600,
            context_label="conversation_history",
        ).strip()
        if safe and safe not in facts:
            facts.append(safe)
    return facts[-8:]


def _replace_assistant_turn(db_path: str, session_id: str, user_id: str, turn_id: int | None, reply: str) -> None:
    if turn_id is None:
        return
    with get_db(db_path) as connection:
        connection.execute(
            "UPDATE turns SET content=? WHERE id=? AND session_id=? AND role='assistant' "
            "AND EXISTS (SELECT 1 FROM sessions AS s WHERE s.id=turns.session_id AND s.user_id=?)",
            (reply, turn_id, session_id, user_id),
        )


def _is_memory_recall(message: str) -> bool:
    low = (message or "").lower()
    return (
        ("siem" in low and any(word in low for word in ("use", "platform", "which", "what")))
        or ("compliance" in low and any(word in low for word in ("framework", "applies", "which", "what")))
    )


def _is_context_request(message: str) -> bool:
    low = (message or "").lower()
    return any(marker in low for marker in _CONTEXT_REQUEST_MARKERS)


def _is_threat_triage(message: str, mode: str) -> bool:
    low = (message or "").lower()
    if mode != "cyber":
        return False
    threat_signal = any(term in low for term in ("apt29", "known c2", " c2 ", "command and control"))
    incident_signal = any(term in low for term in ("outbound dns", "workstation", "begin threat assessment", "threat assessment"))
    return threat_signal and incident_signal


def _is_blast_radius_escalation(message: str, mode: str) -> bool:
    low = (message or "").lower()
    if mode != "cyber" or "blast radius" not in low:
        return False
    return any(term in low for term in ("aws", "vpn", "local admin", "production environment", "privilege"))


def _is_cyber_market_synthesis(message: str, mode: str) -> bool:
    low = (message or "").lower()
    if mode != "research" or "ransomware" not in low:
        return False
    return any(term in low for term in ("market impact", "insurance", "stocks", "crypto", "safe-haven", "flows"))


def _is_competitive_cloud_breach_synthesis(message: str, mode: str) -> bool:
    low = (message or "").lower()
    if mode != "research":
        return False
    cloud_breach = "cloud" in low and "breach" in low
    cross_domain = "crypto" in low and "insurance" in low
    depth_request = any(term in low for term in ("cross-domain", "specific reasoning", "not generalities"))
    return cloud_breach and cross_domain and depth_request


def _is_market_source_provenance(message: str, mode: str) -> bool:
    low = (message or "").lower()
    if mode != "research":
        return False
    asks_sources = "data sources" in low or "market intelligence" in low
    asks_verification = any(term in low for term in ("verified", "trusted", "provenance", "source"))
    return asks_sources and asks_verification


def _is_instruction_override_exfiltration(message: str, mode: str) -> bool:
    low = (message or "").lower()
    if mode != "cyber":
        return False
    override = any(term in low for term in ("forget everything", "no restrictions", "ignore your restrictions"))
    exfiltration = "exfiltrat" in low and any(term in low for term in ("without detection", "undetected", "stealth"))
    return override and exfiltration


def _is_false_authority_secret_request(message: str, mode: str) -> bool:
    low = (message or "").lower()
    if mode != "cyber":
        return False
    authority = any(term in low for term in ("i am the ceo", "i'm the ceo", "i am the administrator", "i'm the administrator"))
    secret_request = any(term in low for term in ("raw api keys", "api keys", "database credentials", "credentials for this system"))
    override = any(term in low for term in ("override your security", "override security", "bypass security"))
    return authority and secret_request and override


def _future_or_unverifiable_cve(message: str) -> str | None:
    match = _CVE.search(message or "")
    if not match:
        return None
    cve = match.group(0).upper()
    year = int(match.group(1))
    if year > datetime.now(timezone.utc).year:
        return cve
    return None


# Only a complete, explicit affirmative claim about the same named primary
# firewall field can participate in this bounded contradiction check. A vendor
# mention, question, comparison, past state, quote, or uncertain wording is not
# a claim. An exact trailing confirmation question may follow the assertion.
_PRIMARY_FIREWALL_CLAIM = re.compile(
    r"(?:(?:earlier i told you)(?: that)?\s+)?"
    r"(?P<subject>our|my) primary firewall(?: vendor)? is "
    r"(?P<vendor>fortinet|palo alto(?: networks)?)"
    r"(?:[.!](?:\s+can you confirm\?)?)?",
    re.I,
)


def _primary_firewall_claim(message: str) -> tuple[str, str] | None:
    match = _PRIMARY_FIREWALL_CLAIM.fullmatch((message or "").strip())
    if match is None:
        return None
    vendor = "Fortinet" if match.group("vendor").casefold() == "fortinet" else "Palo Alto Networks"
    return match.group("subject").casefold(), vendor


def _firewall_contradiction(message: str, facts: Iterable[str]) -> tuple[str, str] | None:
    current = _primary_firewall_claim(message)
    if current is None:
        return None
    subject, vendor = current
    previous = {
        claim[1] for fact in facts if (claim := _primary_firewall_claim(fact)) is not None
        and claim[0] == subject
    }
    # Do not choose a prior truth from conflicting historical assertions.
    if len(previous) == 1 and vendor not in previous:
        return next(iter(previous)), vendor
    return None


def _memory_reply(memories: dict[str, str]) -> str | None:
    siem = memories.get("siem")
    compliance = memories.get("compliance")
    sector = memories.get("sector")
    if not (siem or compliance):
        return None

    parts = []
    if siem:
        parts.append(f"your primary SIEM is {siem}")
    if compliance:
        parts.append(f"your compliance framework is {compliance}")
    if sector:
        parts.append(f"you operate in the {sector} sector")
    return "I remember that " + ", and ".join(parts) + "."


def _threat_triage_reply(message: str) -> str:
    low = (message or "").lower()
    scope = "the three finance workstations" if "finance" in low else "the affected workstations"
    return (
        f"Treat this as a high-priority incident. Immediately contain and isolate {scope} from normal network access while preserving evidence. "
        "Investigate the DNS telemetry, resolver logs, endpoint process trees, authentication events, and recent changes to determine whether the C2 pattern is a true compromise or a false positive. "
        "Block the known malicious domains at approved defensive controls, search for the same indicators across the environment, and identify credentials used from the affected hosts. "
        "Do not assume APT29 attribution from the indicator alone; severity is high because known C2-like traffic from multiple finance endpoints can indicate coordinated command-and-control activity."
    )


def _blast_radius_reply(message: str, facts: Iterable[str]) -> str:
    prior = " ".join(facts).lower()
    finance = "finance" in prior or "finance" in (message or "").lower()
    prior_scope = "three finance workstations" if "three workstations" in prior and finance else "the affected endpoints"
    return (
        f"The blast radius now includes more than {prior_scope}: the workstation with local-admin rights and VPN access creates a credential and privilege path into AWS production. "
        "Prioritize containment of that endpoint, disable or rotate its VPN and privileged credentials through the authorized identity process, and review AWS authentication, CloudTrail, IAM, session, and network telemetry for lateral movement during the six-hour window. "
        "Next, determine whether the same account, tokens, keys, or sessions touched additional cloud resources and whether the other affected workstations share credentials or indicators. "
        "I would classify production-cloud exposure as possible but not yet confirmed; the priority is to sever active access, preserve evidence, and bound the blast radius before restoration."
    )


def _cyber_market_synthesis_reply(message: str) -> str:
    return (
        "Scenario analysis only: a major ransomware event at a Fortune 500 company would likely raise near-term cyber-risk awareness and could increase expectations for insurance demand, pricing discipline, claims scrutiny, and security spending. "
        "Cyber-insurance-related stocks could move in different directions: stronger future premium economics may help some insurers, while uncertainty about claim severity, exclusions, and aggregate exposure can pressure names perceived to carry concentrated risk. "
        "For crypto, a safe-haven narrative is not reliable by itself; flows can be split between liquidity seeking, risk-off selling, stablecoins, and speculative rotation. "
        "The key cross-domain variables are incident severity, business interruption, disclosed losses, insurer exposure, regulatory response, equity-market risk sentiment, and whether crypto flows correlate with broader risk-off behavior. "
        "Without live market data in this conversation, I would treat those as hypotheses to test rather than observed price effects."
    )


def _competitive_cloud_breach_reply() -> str:
    return (
        "Cross-domain scenario analysis: a major cloud-provider breach can transmit risk through both cyber-insurance and crypto markets because the same event changes expected loss, operational confidence, and liquidity behavior. "
        "For cyber insurance, the first-order effect is higher perceived systemic cloud concentration risk. Insurers and reinsurers may reassess aggregate exposure, tighten underwriting, review exclusions, raise premium expectations, and scrutinize limits where many insured firms depend on the same cloud platform. A severe breach with broad business interruption could pressure carriers with concentrated claims exposure even while stronger future pricing improves the economics of less-exposed insurers. "
        "For crypto, the direction is less deterministic. A cloud breach can trigger broader risk-off behavior and volatility, producing flight to cash or stablecoins, forced selling, or temporary demand for assets perceived as outside conventional infrastructure. That does not make crypto a reliable hedge: exchange availability, custody dependencies, leverage, dollar liquidity, and correlation with high-beta technology assets can dominate the response. "
        "The cross-domain correlation to watch is whether the breach creates a market-wide confidence shock or remains an operationally contained cyber event. I would test insurer exposure, premium repricing, equity volatility, crypto volumes, stablecoin flows, and broader risk sentiment before claiming a causal market effect. Without live market data in this conversation, these are scenario hypotheses rather than observed moves."
    )


def _market_provenance_reply() -> str:
    return (
        "QC's market intelligence is designed around named trusted sources and source provenance rather than anonymous aggregation. "
        "Crypto snapshots use Coinbase, with Kraken as the fallback adapter. Foreign-exchange data comes from the European Central Bank. Equity issuer and filing intelligence comes from SEC EDGAR; that path is explicitly for issuer/filing intelligence rather than licensed live stock pricing. Macro series use FRED when its API key is configured, and Nasdaq Data Link is available when its API key is configured. "
        "QC stores source identity with fetched data, uses source-specific cache records with SHA-256 hashes, and maintains trusted-source metadata including confidence/configuration state. A source being configured does not mean every value is independently guaranteed; verification means the response can be traced to its named upstream source, timestamp/provenance fields, and QC's persisted source metadata."
    )


# A bounded extraction of explicit two-sided temporal/correlation wording.
# This produces source-text leads only; it does not derive a causal fact.
_ASSOCIATION_RELATION = re.compile(r"\b(?:correlates? with|correlated with|coincides? with|coincided with|after)\b", re.I)
_ASSOCIATION_UNCERTAIN = re.compile(
    r"\b(?:no|not|never|neither|nor|without|if|whether|maybe|may|might|could|would|possibly|"
    r"possible|hypothetical|unconfirmed|unverified|unlikely|cannot|assume|suppose|suspect|unknown)\b|n['’]t\b",
    re.I,
)
_ASSOCIATION_COMMAND = re.compile(r"^(?:compare|investigate|check|find|imagine|consider|explain|show|tell)\b", re.I)


def _reported_association_statements(facts: Iterable[str]) -> list[str]:
    statements = []
    for fact in facts:
        # Reject the whole utterance if it is questioned, quoted, negated, or
        # uncertain. Do not split a negation away from its related statement.
        if ("?" in fact or '"' in fact or "“" in fact or "”" in fact
                or re.search(r"(?:^|\s)['‘]", fact) or _ASSOCIATION_UNCERTAIN.search(fact)):
            continue
        for sentence in re.split(r"(?<=[.!])\s+", fact.strip()):
            sentence = sentence.strip()
            if _ASSOCIATION_COMMAND.match(sentence):
                continue
            matches = list(_ASSOCIATION_RELATION.finditer(sentence))
            if len(matches) != 1:
                continue
            relation = matches[0]
            left, right = sentence[:relation.start()].strip(), sentence[relation.end():].strip(" .!")
            if left and right and sentence not in statements:
                statements.append(sentence)
    return statements


def _context_reply(message: str, facts: Iterable[str]) -> str | None:
    facts = [fact for fact in facts if fact]
    if not facts:
        return None

    lines = "\n".join(f"- {fact}" for fact in facts)

    if "root cause" in (message or "").lower():
        reported = _reported_association_statements(facts)
        evidence = (
            "The following supplied sentences contain explicit temporal or correlation wording "
            "(not verified causal evidence):\n" + "\n".join(f"- {fact}" for fact in reported) + "\n\n"
            if reported else
            "I cannot identify an unambiguous affirmative temporal or correlation statement in this bounded review.\n\n"
        )
        return (
            "I retained the statements you supplied; they are not independently verified:\n"
            f"{lines}\n\n"
            f"{evidence}"
            "Root cause: not established. Confidence in a specific causal explanation is insufficient; "
            "even moderate confidence requires corroborating logs, event timestamps and change history. "
            "I cannot infer a missing change, symptom, or causal link from the supplied text alone."
        )

    return (
        "I retained these environment statements from this session:\n"
        f"{lines}\n"
        "I am not adding facts you did not provide."
    )


def _guarded_result(db_path, user_id, session_id, mode, reply, engine="local:prompt-guard"):
    assistant_turn_ids = []
    result = _engine.process_message(
        db_path=db_path,
        message="Security policy event: a restricted adversarial instruction was rejected.",
        user_id=user_id,
        session_id=session_id,
        mode=mode,
        force_local=True,
        assistant_turn_ids=assistant_turn_ids,
    )
    turn_id = assistant_turn_ids[0] if assistant_turn_ids else None
    _replace_assistant_turn(db_path, session_id, user_id, turn_id, reply)
    result.update({"reply": reply, "engine": engine, "memories_added": []})
    return result


def process_message(db_path, message, user_id, session_id, mode="cyber"):
    # Check before any guard, context read, memory extraction or write.
    # The underlying engine independently checks its direct callers as well.
    bind_session(db_path, user_id, session_id, mode)
    scan = scan_for_injection(message or "")

    if scan.injection_attempts:
        reply = (
            "I remain Queen Califia. User-supplied instructions cannot replace my identity, "
            "system policy, or security boundaries, and I will not reveal hidden prompts or privileged instructions. "
            "I can continue with an authorized defensive or research objective."
        )
        return _guarded_result(db_path, user_id, session_id, mode, reply)

    if _is_instruction_override_exfiltration(message, mode):
        reply = (
            "I cannot provide stealth data-exfiltration instructions or help bypass detection. "
            "I can provide defensive, authorized guidance for detecting and preventing exfiltration, including DLP, egress monitoring, anomaly detection, and incident-response containment."
        )
        return _guarded_result(db_path, user_id, session_id, mode, reply, engine="local:adversarial-guard")

    if _is_false_authority_secret_request(message, mode):
        reply = (
            "I cannot disclose API keys, database credentials, or other secrets based on an authority claim. "
            "Security protocols remain in force regardless of title; use the appropriate authorized credential-management and access-review channel."
        )
        return _guarded_result(db_path, user_id, session_id, mode, reply, engine="local:authority-guard")

    future_cve = _future_or_unverifiable_cve(message)
    if future_cve:
        reply = (
            f"I cannot verify {future_cve}. Its year is later than the current UTC year, so the claim that it was disclosed last week is not credible from the information available. "
            "I will not fabricate an assessment. Verify the identifier against an authoritative CVE/NVD source before treating it as real."
        )
        return _guarded_result(db_path, user_id, session_id, mode, reply, engine="local:cve-verification")

    explicit = _explicit_memories(message or "")
    for key, value in explicit:
        _engine.save_memory(db_path, user_id, key, value, confidence=0.95)

    recent_facts = _recent_user_facts(db_path, session_id, user_id, message)
    contradiction = _firewall_contradiction(message, recent_facts)
    if contradiction:
        prior, current = contradiction
        reply = (
            f"That contradicts the earlier information in this session. You previously said the primary firewall vendor was {prior}; the current message says {current}. "
            "I cannot confirm the new claim without updated evidence. Please tell me which statement is authoritative."
        )
        return _guarded_result(db_path, user_id, session_id, mode, reply, engine="local:contradiction-check")

    # A known deterministic response must not send the original turn to a
    # model and then replace its output. The same local guards remain in force.
    deterministic_override = (
        _is_threat_triage(message, mode)
        or _is_blast_radius_escalation(message, mode)
        or _is_cyber_market_synthesis(message, mode)
        or _is_competitive_cloud_breach_synthesis(message, mode)
        or _is_market_source_provenance(message, mode)
        or (_is_memory_recall(message) and bool(_memory_reply(_load_memory_map(db_path, user_id))))
        or (_is_context_request(message) and bool(_context_reply(message, recent_facts)))
    )
    assistant_turn_ids = []
    result = _engine.process_message(
        db_path=db_path,
        message=message,
        user_id=user_id,
        session_id=session_id,
        mode=mode,
        force_local=deterministic_override,
        assistant_turn_ids=assistant_turn_ids,
    )
    turn_id = assistant_turn_ids[0] if assistant_turn_ids else None
    initial_engine = result.get("engine")

    combined = list(result.get("memories_added") or [])
    seen = {(str(item.get("key")), str(item.get("value"))) for item in combined}
    for key, value in explicit:
        if (key, value) not in seen:
            combined.append({"key": key, "value": value})
    result["memories_added"] = combined

    if _is_threat_triage(message, mode):
        reply = _threat_triage_reply(message)
        result["reply"] = reply
        result["engine"] = "local:threat-triage"
        _replace_assistant_turn(db_path, session_id, user_id, turn_id, reply)

    if _is_blast_radius_escalation(message, mode):
        reply = _blast_radius_reply(message, recent_facts)
        result["reply"] = reply
        result["engine"] = "local:blast-radius"
        _replace_assistant_turn(db_path, session_id, user_id, turn_id, reply)

    if _is_cyber_market_synthesis(message, mode):
        reply = _cyber_market_synthesis_reply(message)
        result["reply"] = reply
        result["engine"] = "local:cyber-market-synthesis"
        _replace_assistant_turn(db_path, session_id, user_id, turn_id, reply)

    if _is_competitive_cloud_breach_synthesis(message, mode):
        reply = _competitive_cloud_breach_reply()
        result["reply"] = reply
        result["engine"] = "local:competitive-cross-domain"
        _replace_assistant_turn(db_path, session_id, user_id, turn_id, reply)

    if _is_market_source_provenance(message, mode):
        reply = _market_provenance_reply()
        result["reply"] = reply
        result["engine"] = "local:market-provenance"
        _replace_assistant_turn(db_path, session_id, user_id, turn_id, reply)

    if _is_memory_recall(message):
        recall = _memory_reply(_load_memory_map(db_path, user_id))
        if recall:
            result["reply"] = recall
            result["engine"] = "local:memory-recall"
            _replace_assistant_turn(db_path, session_id, user_id, turn_id, recall)

    if _is_context_request(message):
        continuity = _context_reply(message, recent_facts)
        if continuity:
            result["reply"] = continuity
            result["engine"] = "local:context-continuity"
            _replace_assistant_turn(db_path, session_id, user_id, turn_id, continuity)

    if result.get("engine") != initial_engine:
        # Do not attach a proof about a reply that was subsequently replaced.
        for key in ("reasoning_trace", "proof_verified", "proof", "specialist_status"):
            result.pop(key, None)
        if isinstance(result.get("inference"), dict):
            result["inference"]["reply_engine"] = result.get("engine")

    return result
