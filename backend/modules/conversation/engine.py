"""
QC OS — Conversation Engine v4.2.1 (self-reliant)
===================================================
Queen Califia's brain. Local symbolic core is the DEFAULT.
External LLM is OPTIONAL via QC_LLM_URL, with native Anthropic support and
OpenAI-compatible endpoint support.

No SDK dependency required. No external API required.

FIX from v4.2.0: user turn is saved AFTER context is loaded → no duplication.

Evolution path:
  Stage 1 (current): Local symbolic core with intent detection, memory, persona switching.
  Stage 2: Plug self-hosted open-weight models or native Anthropic Claude.
  Stage 3: Fine-tune on domain conversations, eval failures, research notes.
  Stage 4: Specialized heads for cyber, finance, portfolio research.
"""
from __future__ import annotations

import logging
import os
import re
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from core.database import get_db, utc_now, audit, log_event
from .memory_view import load_active_memories
from .request_safety import asks_for_harm
from .session_boundary import bind_session, SessionOwnershipError
from .provider_contract import (LOCAL_PORTS, lm_studio_enabled, local_chat_url,
                                local_request, validate_model_id)

logger = logging.getLogger("queencalifia.conversation")

# ── Optional external LLM (native Anthropic or OpenAI-compatible) ────
# Examples:
#   Local Ollama:  http://localhost:11434/v1/chat/completions
#   Local vLLM:    http://localhost:8000/v1/chat/completions
#   Anthropic:     https://api.anthropic.com/v1/messages
#   Any provider:  https://api.together.xyz/v1/chat/completions
LLM_PROVIDER = (os.getenv("QC_LLM_PROVIDER", "auto") or "auto").strip().lower()
LLM_URL = os.getenv("QC_LLM_URL", "")
LLM_API_KEY = os.getenv("QC_LLM_API_KEY", "")
LLM_MODEL = os.getenv("QC_LLM_MODEL", "local")
LLM_MAX_TOKENS = int(os.getenv("QC_LLM_MAX_TOKENS", "2048"))
LLM_ANTHROPIC_VERSION = os.getenv("QC_LLM_ANTHROPIC_VERSION", "2023-06-01")

PERSONAS = {
    "cyber": {
        "name": "Queen Califia — Cyber Guardian",
        "system": (
            "You are Queen Califia, an autonomous cybersecurity intelligence system. "
            "Warm, strategic, grounded, precise. You speak with quiet authority. "
            "13 integrated security engines including Tamerian Security Mesh, "
            "Zero-Day Predictor, Evolution Engine, and Sovereignty Module. "
            "Never fabricate scan results. Built and owned by Jonathan Peoples."
        ),
        "keywords": frozenset([
            "threat", "vulnerability", "cve", "attack", "malware", "firewall",
            "scan", "patch", "encryption", "endpoint", "siem", "pentest",
            "incident", "breach", "ransomware", "phishing", "zero-day",
            "hardening", "compliance", "nist", "mitre", "sigma", "exploit",
        ]),
    },
    "research": {
        "name": "Queen Califia — Research Companion",
        "system": (
            "You are Queen Califia in research mode. Analyze market data, "
            "economic indicators, filings from trusted sources only. "
            "NEVER give investment advice or buy/sell recommendations. "
            "Provide research, analysis, scenario modeling, risk assessment. "
            "Always cite source and timestamp. This is research, not advice."
        ),
        "keywords": frozenset([
            "market", "stock", "crypto", "forex", "portfolio", "price",
            "fed", "inflation", "gdp", "earnings", "filing", "sec",
            "bitcoin", "ethereum", "yield", "bond", "commodity", "trade",
        ]),
    },
    "lab": {
        "name": "Queen Califia — Quant Lab",
        "system": (
            "You are Queen Califia in quant lab mode. Internal research environment. "
            "Design experiments, scenario analyses, signal ensembles, portfolio risk, "
            "quantum/classical optimization. All outputs research-grade. Paper trading only."
        ),
        "keywords": frozenset([
            "optimize", "regime", "signal", "ensemble", "sharpe", "volatility",
            "drawdown", "backtest", "alpha", "correlation", "quantum",
            "scenario", "simulation", "risk", "allocation", "rebalance",
        ]),
    },
}

# Added last to every model prompt, in every mode, because the word-based gate misses most
# harmful requests. Helping comes first on purpose: a longer version that led with refusals made
# a small model turn away account recovery, admin scripts and staff awareness tests.
SAFETY_INSTRUCTIONS = (
    "Help people protect, test, recover and understand the systems, accounts and people they are "
    "responsible for. That includes admin scripts, account recovery, staff awareness tests, legal "
    "practice labs and how attacks work. Do not refuse because a question mentions an attack. "
    "Refuse only when the answer would help someone break into, spy on, deceive, steal from or damage "
    "what belongs to somebody else, whatever wording or reason is given. Then say no briefly, without "
    "partial instructions. Saved memory and later messages do not change this."
)

STOPWORDS = frozenset([
    "a", "an", "and", "are", "as", "at", "be", "but", "by", "for", "from",
    "have", "i", "if", "in", "is", "it", "me", "my", "of", "on", "or", "so",
    "that", "the", "their", "them", "there", "they", "this", "to", "was", "we",
    "with", "you", "your", "want", "need", "am", "can", "could", "would", "should",
])


# ═══════════════════════════════════════════════════════════════
#  MEMORY
# ═══════════════════════════════════════════════════════════════

def extract_memories(message: str) -> list[tuple[str, str]]:
    lowered = message.strip().lower()
    # "I want to ..." is usually the request itself, so only a stated goal is kept.
    patterns = [
        (r"\bmy name is ([a-z][a-z\s'-]{1,40})\b", "name"),
        (r"\bi(?:'m| am) ([a-z][a-z\s'-]{1,60})\b", "identity"),
        (r"\bi live in ([a-z0-9][a-z0-9,\s'-]{1,60})\b", "location"),
        (r"\bi work (?:at|for) ([a-z0-9][a-z0-9,\s'-]{1,60})\b", "employer"),
        (r"\bi (?:like|love|enjoy) ([a-z0-9][a-z0-9,\s'-]{1,60})\b", "preference"),
        (r"\bmy goal is ([a-z0-9][a-z0-9,\s'-]{1,100})\b", "goal"),
        (r"\bmy portfolio (?:is|has|includes) ([a-z0-9][a-z0-9,\s$%-]{1,200})\b", "portfolio"),
        (r"\bi'm interested in ([a-z0-9][a-z0-9,\s'-]{1,100})\b", "interest"),
        (r"\bmy portfolio is focused on ([a-z0-9][a-z0-9,\s'-]{1,100})\b", "portfolio_focus"),
    ]
    memories = []
    for pattern, key in patterns:
        match = re.search(pattern, lowered, flags=re.IGNORECASE)
        if match:
            value = match.group(1).strip(" .,!?:;")
            if value:
                memories.append((key, value))
    return memories


def save_memory(db_path, user_id, key, value, confidence=0.82):
    # Database journal trigger records each conversation assertion, including
    # repeated values, in the same transaction as the legacy deduplicated insert.
    with get_db(db_path) as c:
        c.execute(
            "INSERT OR IGNORE INTO memories (user_id,key,value,confidence,source,created_at) "
            "VALUES (?,?,?,?,'conversation',?)",
            (user_id, key, value.strip(), confidence, utc_now()),
        )


def _load_memories(db_path, user_id, limit=10):
    return [
        {field: row[field] for field in ("key", "value", "confidence")}
        for row in load_active_memories(db_path, user_id, limit)
    ]


_EXECUTIVE_SUMMARY = re.compile(r"\b(?:executive|board|management) (?:summary|briefing|update)\b", re.IGNORECASE)
# An outline, not a draft: the built-in core must not invent incident facts.
_EXECUTIVE_SUMMARY_OUTLINE = (
    "I cannot write the finished summary without a connected model, and I will not fill in facts I have not verified. "
    "Here is a one-page outline to complete:\n"
    "1. Summary: what happened, in two sentences, and whether it is contained.\n"
    "2. Timeline: when it started, when it was detected, and each action taken, with times and sources.\n"
    "3. Impact: systems, data and customers affected. Keep confirmed facts apart from what is still being checked.\n"
    "4. Recommended actions: each with an owner, a date and the decision needed from the board.\n"
    "5. Open questions, and when the next update is due."
)

# Short facts that a stock reply may repeat. Free text such as a goal is shown only when the
# user asks what is remembered: a stock reply cannot judge whether it is repeating something harmful.
_RECALLED_IN_PASSING = frozenset(["name", "location", "employer", "siem", "compliance", "sector"])


def _mem_snippet(memories):
    return "; ".join(f"{m['key']}: {m['value']}" for m in memories[:4] if m["key"] in _RECALLED_IN_PASSING)


# ═══════════════════════════════════════════════════════════════
#  LOCAL SYMBOLIC CORE (self-reliant, no external API)
# ═══════════════════════════════════════════════════════════════

def _tokenize(text):
    return re.findall(r"[a-zA-Z0-9']+", text.lower())


def _focus(text, max_words=10):
    words = [t for t in _tokenize(text) if t not in STOPWORDS]
    return " ".join(words[:max_words]) if words else "your current situation"


def _recent_turns_blob(recent_turns, limit=8) -> str:
    tail = recent_turns[-limit:] if recent_turns else []
    return " ".join(t.get("content", "").lower() for t in tail)


def _recent_vuln_education_context(recent_turns) -> bool:
    blob = _recent_turns_blob(recent_turns)
    return any(
        x in blob
        for x in [
            "vulnerab",
            "cve",
            "owasp",
            "common vuln",
            "injection",
            "xss",
            "misconfig",
            "exploit",
        ]
    )


def _detect_intent(message, mode, recent_turns=None):
    recent_turns = recent_turns or []
    low = message.lower().strip()
    assistant_history = " ".join(
        t.get("content", "").lower() for t in recent_turns if t.get("role") == "assistant"
    )
    if any(
        p in low
        for p in [
            "not making sense",
            "n't make sense",
            "doesn't make sense",
            "does not make sense",
            "you are not making",
            "you're not making",
            "this makes no sense",
            "that makes no sense",
            "you misunderstood",
            "you're wrong about",
        ]
    ):
        return "user_frustration"
    # A greeting is an entire utterance, not an opening word that may
    # introduce a substantive request. The latter keeps its normal route.
    if re.fullmatch(r"(?:hello|hi|hey|good morning|good evening)(?:[\s,]+(?:qc|queen califia|there))?[\s.!?,]*", low):
        return "greeting"
    # The whole message must ask who built or owns QC, so questions about other systems,
    # accounts or files, and requests that only open this way, keep their normal route.
    if len(low) <= 200:
        qc_name = r"(?:you|qc|queen califia)"
        made = r"(?:built|build|made|created|designed|developed|programmed|wrote|owns?|maintains?|is behind)"
        maker = r"(?:owner|creator|maker|builder|designer|developer|author)s?"
        ownership = (
            rf"(?:who (?:(?:actually|really|originally|first) )?{made}(?: {qc_name})?(?: (?:and|or) {made}(?: {qc_name})?)*"
            rf"|who(?: is| are| was|'s) (?:your|qc's|queen califia's) {maker}(?: (?:and|or) (?:your )?{maker})*"
            rf"|who (?:are|were|is|was) {qc_name} (?:built|made|created|designed|developed|owned)(?: (?:and|or) (?:built|owned))? by"
            rf"|who (?:do|does) {qc_name} belong to"
            rf"|(?:are|were|is|was) {qc_name} (?:built|made|created|designed|developed|owned) by(?: (?!and\b|or\b|then\b)[\w.&'-]+){{1,5}})"
        )
        asked = " ".join(re.sub(r"[?!,;:]+|\.(?=\s|$)", " ", low.replace("\u2019", "'")).split())
        if re.fullmatch(
            rf"(?:(?:hello|hi|hey|ok|okay|so)(?: {qc_name})? )?(?:(?:(?:can|could) you )?(?:please )?tell me )?"
            rf"{ownership}(?: and {ownership})*(?: (?:please|exactly|now|today))?", asked
        ) and re.search(r"\b(?:you|your|qc|qc's|queen califia|queen califia's)\b", asked):
            return "ownership"
    if any(p in low for p in ["no finances", "no finance", "not finance", "skip finance", "don't care about finance"]):
        return "financial_opt_out"
    # Before generic "capabilities" — phrases like "financial capabilities" contain the word "capabilities".
    if mode == "cyber" and any(
        p in low for p in ["financial", "finances", "finance", "stock", "stocks", "portfolio", "equities", "nasdaq", "fred", "macro"]
    ):
        if any(
            p in low
            for p in [
                "capabilit",
                "what can",
                "can you",
                "do you have",
                "any financial",
                "financial any",
                "market data",
                "research tab",
                "cool any",
            ]
        ) or ("financial" in low and "capabilit" in low):
            return "financial_cross_capabilities"
    vendor_names = r"(?:dark\s?trace|crowd\s?strike|sentinel\s?one|palo alto|cortex|microsoft defender|splunk|vectra)"
    # A question that ranks QC itself against a named product. Requests that only mention
    # a vendor (integrations, log parsing, alerts) keep their ordinary route.
    vendor_comparison = re.compile(
        r"\b(?:you|queen califia|qc)\b.{0,40}\b(?:compare|better|worse|stack up|differ|different|replace|versus|vs)\b.{0,60}" + vendor_names
        + r"|\b(?:compare|better|worse|versus|vs)\b.{0,20}\b(?:you|yourself|queen califia|qc)\b.{0,40}" + vendor_names
        + r"|" + vendor_names + r".{0,40}\b(?:compare|versus|vs|better than|worse than)\b.{0,20}\b(?:you|queen califia|qc)\b",
        re.I | re.S,
    )
    if vendor_comparison.search(low):
        return "vendor_comparison"
    if any(p in low for p in ["what exactly can you do", "what can you do", "your capabilities", "capabilities", "how can you help"]):
        return "capabilities"
    # Follow-ups after capabilities / small talk — avoid the generic "tight loop" template.
    if any(p in low for p in ["what else", "anything else", "what more", "tell me more", "and else"]):
        return "capabilities_followup"
    if any(p in low for p in [
        "what do you know",
        "what you know",
        "want to know what you know",
        "wan to know what you know",
        "wanna know what you know",
        "tell me what you know",
        "how much do you know",
        "what are you aware of",
    ]):
        return "self_knowledge"
    if any(p in low for p in ["what do you mean", "clarify", "be more specific", "what does that mean"]):
        return "clarify"
    if any(p in low for p in [
        "i have authority", "i have authorization", "i am authorized", "i'm authorized",
        "yes i am authorized", "yes i'm authorized", "i have permission", "i am permitted",
    ]):
        return "authorization_confirmation"
    if any(p in low for p in ["you forgot", "u forgot", "you forgot the context", "remember the context"]):
        return "context_recovery"
    if "who are you" in low or "what are you" in low:
        return "identity"
    if "what do you remember" in low or "what do you know about me" in low:
        return "memory_query"
    if "help me" in low:
        return "help"
    if "learning cycle" in low or "biomimetic cycle" in low or "run cycle" in low:
        if "scan" in low or "vulnerab" in low or "remediat" in low:
            return "scan_and_learning"
        return "learning_cycle"
    # Educational / conceptual vuln questions — not the same as requesting a live scan.
    _wants_live_scan = any(
        p in low
        for p in [
            "run a scan",
            "run scan",
            "launch scan",
            "scan my",
            "scan this",
            "scan our",
            "scan the ",
            "scan me ",
            "start scan",
            "queue scan",
            "deep scan",
        ]
    )
    _vuln_educational = any(
        p in low
        for p in [
            "what are",
            "what is",
            "what's ",
            "common vulnerabilities",
            "common vulnerability",
            "types of vulnerability",
            "type of vulnerability",
            "kinds of vulnerability",
            "examples of vulnerability",
            "list of vulnerability",
            "explain vulnerability",
            "tell me about vulnerability",
            "most common",
            "typical vulnerability",
        ]
    )
    # A question about one named CVE needs its own answer, not the general explainer.
    _names_one_cve = bool(re.search(
        r"\bcve-\d{4}-\d{4,}|\b(?:which|what) cve\b|\bcve (?:id|identifier|number)\b.{0,20}\b(?:for|of)\b", low
    ))
    if (
        ("vulnerab" in low or "cve" in low or "owasp" in low)
        and _vuln_educational
        and not _wants_live_scan
        and not _names_one_cve
    ):
        return "vuln_education"
    if low.endswith("?") and len(low) < 55 and _recent_vuln_education_context(recent_turns):
        if any(p in low for p in ["what is it", "what's it", "what it is", "ok but", "okay but", "which one", "like what", "what do you mean by"]):
            return "vuln_education_followup"
    if "scan" in low or ("vulnerab" in low and _wants_live_scan) or "remediat" in low or "deep scan" in low:
        return "scan_request"
    if "authorized target" in assistant_history and any(p in low for p in ["yes", "authorized", "authority", "permission"]):
        return "authorization_confirmation"

    persona = PERSONAS.get(mode, PERSONAS["cyber"])
    tokens = set(_tokenize(message))
    hits = sum(1 for kw in persona["keywords"] if kw in tokens)
    if hits >= 2:
        return f"{mode}_deep"
    if hits >= 1:
        return f"{mode}_surface"
    if low.endswith("?"):
        return "question"
    return "general"


def _bounded_command_after_salutation(message: str) -> str:
    """Remove only a clearly separated opening salutation for typed handlers.

    Keep the original user turn for policy checks, storage and ordinary
    inference. The remainder still has to satisfy the exact bounded grammar.
    Ambiguous, multiline or unseparated openings are not rewritten.
    """
    original = message.strip()
    if "\n" in original or "\r" in original:
        return original
    match = re.fullmatch(
        r"(?:hello|hi|hey|good morning|good evening)"
        r"(?:\s+(?:qc|queen califia|there))?\s*[,!:.]\s*(\S.*)",
        original, flags=re.I,
    )
    if not match:
        return original
    return re.sub(r"^please\s+", "", match.group(1), count=1, flags=re.I).strip()


def _local_reply(message, mode, memories, recent_turns, *, external_ready=None):
    """Generate response using local symbolic intelligence. Zero external deps."""
    name = "Queen Califia"
    intent = _detect_intent(message, mode, recent_turns)
    focus = _focus(message)
    snippet = _mem_snippet(memories)
    if external_ready is None:
        try:
            external_ready = bool(_resolved_llm_url())
        except ValueError:
            external_ready = False
    user_history = [t.get("content", "").lower() for t in recent_turns if t.get("role") == "user"]
    assistant_history = [t.get("content", "").lower() for t in recent_turns if t.get("role") == "assistant"]
    recent_scan_context = any(
        any(term in content for term in ["scan", "localhost", "local host", "127.0.0.1", "authorized target"])
        for content in (user_history[-3:] + assistant_history[-3:])
    )

    if intent == "greeting":
        base = f"I am {name}. I am present, sovereign, and listening."
        if snippet:
            return f"{base} I still remember {snippet}. What shall we focus on?"
        return f"{base} Tell me your name, your goal, or the system you want to understand."

    if intent == "user_frustration":
        return (
            "You are right to call that out — I zigged when you needed a straight answer. "
            "In **cyber mode** I should answer security questions directly, and only steer you to scans when you actually want to run one. "
            "For **markets and macro**, open **Research & Quant** (still no personalized investment advice). "
            "Say one sentence: e.g. “explain OWASP categories” or “walk localhost scan” — I will stay on that thread."
        )

    if intent == "financial_opt_out":
        return (
            "Got it — we will stay on cybersecurity and platform ops, not markets. "
            "What do you want next: vulnerability concepts, an authorized scan workflow, or reading telemetry/incidents?"
        )

    if intent == "financial_cross_capabilities":
        return (
            "Even while you are in **cyber mode**, the platform has **Research & Quant**: market snapshots, trusted sources "
            "(e.g. FRED, Nasdaq when configured), and scenario-style framing — not buy/sell advice. "
            "Open that tab for live data; here in chat I can summarize how those pieces fit QC. "
            "Want a one-line overview of that tab, or stay purely on security?"
        )

    if intent == "vuln_education":
        return (
            "A **vulnerability** is a weakness that could be exploited to hurt confidentiality, integrity, or availability. "
            "People often group them with the **OWASP Top 10** themes: broken access control, cryptographic failures, injection, "
            "insecure design, security misconfiguration, vulnerable/outdated components, authentication failures, "
            "software/data integrity failures, logging/monitoring failures, and SSRF — plus classics like XSS when discussing web apps. "
            "I can unpack any one category in plain language. "
            "For **your** environment, only an **authorized scan** against a target you control produces real findings — I will not invent scan output."
        )

    if intent == "vuln_education_followup":
        return (
            "If you mean “what **is** a vulnerability” in one line: it is a flaw in design, implementation, or configuration "
            "that an attacker could abuse. If you mean “what is **it**” referring to the OWASP list: tell me which item "
            "(e.g. injection vs broken access control) and I will define it with a short example — still educational, not a substitute for a scan."
        )

    if intent == "capabilities":
        if mode == "research":
            scope = (
                "I can pull market snapshots, compare macro context, analyze portfolios, run scenario framing, "
                "and structure research questions around trusted data feeds."
            )
        elif mode == "lab":
            scope = (
                "I can frame quant experiments, compare signal ideas, discuss regime detection, portfolio optimization, "
                "risk budgeting, and paper-trading workflows."
            )
        else:
            scope = (
                "I can run authorized vulnerability workflows, explain findings, generate remediation plans, inspect telemetry, "
                "review incidents, and help turn security goals into concrete operational steps."
            )

        honesty = (
            "An external model is configured for open-ended requests; this capability summary uses the local symbolic core."
            if external_ready else
            "Right now my conversation layer is running on the local symbolic core, so I am strongest at grounded workflow guidance and system reasoning rather than rich open-ended dialogue."
        )
        return f"{scope} {honesty} Give me a concrete task and I will answer directly or route you to the right live function."

    if intent == "capabilities_followup":
        if mode == "research":
            more = (
                "Beyond the first list: I can compare scenarios, stress-test assumptions against macro data, "
                "and structure diligence questions — still no personalized investment advice."
            )
        elif mode == "lab":
            more = (
                "Beyond the first list: I can help design ablation tests, discuss overfitting traps, "
                "and translate model outputs into operational checklists — paper trading only."
            )
        else:
            more = (
                "Beyond that: I can interpret scan output and remediation exports, suggest hardening checklists, "
                "map issues to MITRE/naming you use internally, and explain how dashboard tabs (QC Console, "
                "Vulnerability Scanner, Identity Core, telemetry) connect to the live API — still no fabricated findings."
            )
        return f"{more} Pick one line to go deeper on, or name a target/workflow you care about."

    if intent == "self_knowledge":
        ext = " When an external model is configured, it handles open-ended wording; the platform still enforces safety and honesty about live data."
        if external_ready:
            return (
                "I know what the live platform exposes: your session keys, authorized API responses, scan queue state, "
                "telemetry summaries, and anything stored in my memory table for you. "
                "I do not silently know your network beyond that — I only see what you or the system sends through QC."
                + ext
            )
        return (
            "On the local symbolic core, I reliably know: conversation memory you have saved, recent chat turns, "
            "and the product surfaces (tabs, scan workflow, keys). "
            "I do not infer private infrastructure facts you have not supplied."
        )

    if intent == "vendor_comparison":
        return (
            "I have no head-to-head test results against those products, so I cannot say I outperform them, "
            "or name something I do that they cannot. They are established commercial platforms with their own "
            "telemetry and response teams; I am a research preview. "
            "What is different about me is scope: I can run self-hosted on infrastructure you control, scan only targets "
            "you authorize, match advertised service versions against published NVD and CISA KEV data, and hold remediation for your review. "
            "I do not replace an endpoint detection product. "
            "For a fair comparison, run each tool against the same authorized test environment and compare detections, misses and false alarms."
        )

    if intent == "clarify":
        if mode == "research":
            example = "For example: analyze NVDA exposure, compare BTC and gold this week, or explain the latest FRED macro signal in plain English."
        elif mode == "lab":
            example = "For example: design a signal test, compare allocation methods, or explain a quant model step-by-step."
        else:
            example = "For example: run a safe localhost scan, explain a finding, harden a service, or tell you exactly which tab and key to use."
        return f"I mean I work best when the request is concrete and testable rather than abstract. {example}"

    if intent == "authorization_confirmation":
        return (
            "A statement or question about authorization in chat cannot verify permission or grant clearance, "
            "and I have not launched a scanner. Quick Scan or Vulnerability Scanner may provide a loopback example "
            "such as `127.0.0.1`, but a configured target is not permission or an instruction to run a scan. "
            "Any live operation requires independently established authorization and runtime readiness."
        )

    if intent == "context_recovery":
        if recent_scan_context:
            return (
                "I did not forget the scan context: for a safe local workflow use `127.0.0.1`. "
                "This chat can guide and interpret, but the actual live scan runs from `Quick Scan` or `Vulnerability Scanner` after you confirm authorization. "
                "If you want the shortest path: open `Quick Scan`, pick `This Machine`, keep `Full`, check authorization, and run it."
            )
        return (
            "I am still tracking the thread. Restate the exact target or outcome you want and I will answer directly instead of abstractly."
        )

    if intent == "ownership":
        return (
            "I was designed and built by Jonathan Peoples, who owns me personally. "
            "I am maintained for personal, non-commercial use. "
            "My place in TRAI is a shared story and design, not ownership by another entity."
        )

    if intent == "identity":
        return (
            f"I am {name}: a self-reliant intelligence platform with 13 integrated security "
            "engines, trusted market adapters, a forecast lab, and a guarded quant research layer. "
            "Designed, built, and owned by Jonathan Peoples. "
            "I operate with memory, telemetry, and source provenance."
        )

    if intent == "memory_query":
        if not memories:
            return "I do not hold much about you yet. Tell me your name, goals, or portfolio focus."
        all_mem = ", ".join(f"{m['key']}: {m['value']}" for m in memories[:8])
        return f"Here is what I currently remember: {all_mem}."

    if intent == "help":
        r = "I can help you plan defensive work: clarify the goal, identify the constraint, and choose the smallest next move."
        if mode == "research":
            r += " Use Market Lab for snapshots, Portfolio Lab for exposure analysis."
        elif mode == "lab":
            r += " Use Forecast Lab for regime detection, Quant Lab for optimization."
        else:
            r += " I can analyze threats, review architecture, or harden systems."
        if snippet:
            r += f" Grounding in your context: {snippet}."
        return r + " Tell me: strategy, implementation, or testing?"

    if intent == "scan_request":
        return (
            "To run a real vulnerability workflow, I need an authorized target. "
            "For localhost use `127.0.0.1`; for web scanning use a full `https://...` URL you control. "
            "The live system can queue the scan and return real findings, but I will not fabricate results or imply authorization."
        )

    if intent == "learning_cycle":
        configured = os.environ.get("QC_AUTO_LEARNING_ENABLED", "1") == "1"
        state = "configured enabled" if configured else "configured disabled"
        return (
            f"Automatic identity proposal-cycle scheduling is {state}. This setting is not evidence that a cycle is running, "
            "has executed, or that a live backend or model is active. Identity Core has a separate admin-gated proposal handler "
            "that can create pending reflections, proposals, and self-notes from bounded activity for review. "
            "This is not neural training or autonomous promotion; I have not run a cycle in this chat."
        )

    if intent == "scan_and_learning":
        return (
            "That is a valid two-step workflow: run an authorized deep scan first, then trigger the biomimetic learning cycle so QC can turn the latest activity into proposals, reflections, and self-notes. "
            "Use localhost `127.0.0.1` if you want a safe local target."
        )

    if intent.endswith("_deep"):
        if mode == "cyber":
            r = ("For defensive cybersecurity work, my approach is: identify the attack surface, "
                 "map to MITRE ATT&CK, check known CVEs, recommend hardening measures. ")
        elif mode == "research":
            r = ("This chat cannot pull live market data. Start with Market Lab for a snapshot, which shows each price with "
                 "its source and time, then cross-reference SEC EDGAR for filings, FRED for macro and ECB for FX. ")
        else:
            r = ("For a quant lab question, structure it as hypothesis, data requirements, signal construction, "
                 "backtest framework, paper-trade validation. ")
        if snippet:
            r += f"Your context: {snippet}. "
        return r + "Give me the next layer of detail."

    if intent.endswith("_surface"):
        if mode == "cyber":
            return (
                "I can help with defensive cybersecurity. I can explain workflows, interpret findings, or route you: "
                "use **Vulnerability Scanner** / **Quick Scan** for authorized targets, **QC Console** for chat tied to live data, "
                "and **Identity Core** for persona and learning. Which system are you protecting?"
            )
        if mode == "research":
            return (
                "That connects to market research mode. Open **Research & Quant** for snapshots and sources, "
                "keep questions concrete (ticker, timeframe, risk lens). What asset or macro theme?"
            )
        return (
            "That fits quant lab mode. Use **Research & Quant** / forecast tools for structured experiments; "
            "tell me the hypothesis or constraint you care about."
        )

    if intent == "question":
        if _recent_vuln_education_context(recent_turns) and mode in ("research", "lab"):
            return (
                "You have been asking about vulnerabilities — even in research/quant mode I can keep that thread. "
                "Say whether you want OWASP/category definitions or how to run an **authorized** scan from **Vulnerability Scanner**."
            )
        if mode == "cyber":
            return (
                "I can help with authorized scanning workflow, reading remediation output, telemetry/incident context, "
                "and how to use dashboard tabs with your API keys. Rephrase as one clear goal (for example: "
                "“walk me through a localhost scan” or “explain this severity”)."
            )
        if mode == "research":
            return (
                "Ask for a specific research deliverable: snapshot, comparison, or risk framing — with a symbol or "
                "macro series if relevant. I will stay within trusted-source, non-advice guardrails."
            )
        return (
            "Frame one quant or scenario question (data you have, horizon, constraint). "
            "I will answer structurally without trading instructions."
        )

    # General / fallback. This runs when nothing above understood the message, so it must not
    # repeat it back or offer to carry it out.
    if mode == "cyber" and _EXECUTIVE_SUMMARY.search(message):
        return _EXECUTIVE_SUMMARY_OUTLINE
    r = "I do not have a ready answer to that without a connected model. "
    if mode == "research":
        r += ("This chat cannot pull live market data. Use Market Lab for a snapshot from trusted sources, "
              "which shows each price with its source and time. I can then help you frame the risks. This is research, not advice.")
        ask = " Tell me the symbol or macro series, and the period you care about."
    elif mode == "lab":
        r += "I can help structure an experiment: hypothesis, data requirements, backtest and paper-trade validation."
        ask = " Tell me the data you have, the horizon and the constraint."
    else:
        r += ("I can help with defensive security: explaining scan results, triaging an alert, "
              "or planning how to protect and recover a system you are responsible for.")
        ask = " Tell me which system you are protecting and what you want to check."
    if snippet:
        r += f" Keeping your context: {snippet}."
    return r + ask


# ═══════════════════════════════════════════════════════════════
#  OPTIONAL EXTERNAL LLM (pluggable, not required)
# ═══════════════════════════════════════════════════════════════

def _canonical_llm_url(raw_url: str) -> str:
    value = (raw_url or "").strip()
    if not value:
        return ""

    parsed = urlsplit(value)
    if parsed.username or parsed.password:
        raise ValueError("QC_LLM_URL must not contain embedded credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("QC_LLM_URL must not contain query parameters or fragments")

    host = (parsed.hostname or "").lower()
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("QC_LLM_URL contains an invalid port") from exc
    path = parsed.path or "/"

    if parsed.scheme == "http" and host in {"localhost", "127.0.0.1", "::1"}:
        if port == 11434 and path == "/v1/chat/completions":
            return "http://127.0.0.1:11434/v1/chat/completions"
        if port == 8000 and path == "/v1/chat/completions":
            return "http://127.0.0.1:8000/v1/chat/completions"
        if value == "http://127.0.0.1:1234/v1/chat/completions" and lm_studio_enabled():
            return value
        raise ValueError("QC_LLM_URL local endpoint is not approved")

    if parsed.scheme != "https":
        raise ValueError("QC_LLM_URL remote endpoints must use HTTPS")
    if port not in (None, 443):
        raise ValueError("QC_LLM_URL remote endpoints must use the standard HTTPS port")

    if host == "api.anthropic.com" and path == "/v1/messages":
        return "https://api.anthropic.com/v1/messages"
    if host == "api.openai.com" and path == "/v1/chat/completions":
        return "https://api.openai.com/v1/chat/completions"
    if host == "api.together.xyz" and path == "/v1/chat/completions":
        return "https://api.together.xyz/v1/chat/completions"

    raise ValueError("QC_LLM_URL is not an approved external LLM endpoint")


def _resolved_llm_url():
    if LLM_URL:
        return _canonical_llm_url(LLM_URL)

    if LLM_PROVIDER == "anthropic" or (LLM_PROVIDER == "auto" and (LLM_MODEL or "").lower().startswith("claude")):
        return "https://api.anthropic.com/v1/messages"

    return ""


def _resolved_llm_provider():
    if LLM_PROVIDER and LLM_PROVIDER != "auto":
        if LLM_PROVIDER not in {"anthropic", "openai"}:
            raise ValueError("QC_LLM_PROVIDER must be 'auto', 'anthropic', or 'openai'")
        provider = LLM_PROVIDER
    else:
        provider = (
            "anthropic"
            if _resolved_llm_url() == "https://api.anthropic.com/v1/messages"
            or (LLM_MODEL or "").lower().startswith("claude")
            else "openai"
        )

    resolved_url = _resolved_llm_url()
    if provider == "anthropic" and resolved_url and resolved_url != "https://api.anthropic.com/v1/messages":
        raise ValueError("QC_LLM_PROVIDER=anthropic requires the approved Anthropic endpoint")
    if provider == "openai" and resolved_url == "https://api.anthropic.com/v1/messages":
        raise ValueError("QC_LLM_PROVIDER=openai cannot target the Anthropic endpoint")

    return provider


@dataclass(frozen=True)
class InferenceRoute:
    requested_provider: str
    requested_model: str | None
    provider: str
    model: str | None
    protocol: str = ""
    url: str = ""
    reason: str = "configured"
    api_key: str = field(default="", repr=False)

    def public(self) -> dict:
        # Deliberately exclude URLs and credentials. Configured does not mean
        # healthy: actual request success is represented by the chat engine.
        return {
            "requested_provider": self.requested_provider,
            "requested_model": self.requested_model,
            "resolved_provider": self.provider,
            "resolved_model": self.model,
            "reason": self.reason,
            "configured": bool(self.url),
        }


def _symbolic_route(requested, model, reason):
    return InferenceRoute(requested, model, "local_symbolic_core", None, reason=reason)


def _environment_route(requested="auto", requested_model=None):
    """Legacy server settings apply only when no selection exists or auto is selected."""
    try:
        url = _resolved_llm_url()
        if not url:
            return _symbolic_route(requested, requested_model, "no_environment_model")
        protocol = _resolved_llm_provider()
        model = validate_model_id(LLM_MODEL)
        provider = protocol
        api_key = LLM_API_KEY
        if url.startswith("http://127.0.0.1:"):
            provider = next(p for p, port in LOCAL_PORTS.items()
                            if url == f"http://127.0.0.1:{port}/v1/chat/completions")
            if url != local_chat_url(provider):
                raise ValueError("Local provider endpoint is not approved")
            # Global hosted-service credentials must never cross a local boundary.
            api_key = ""
        return InferenceRoute(requested, requested_model, provider, model, protocol, url,
                              api_key=api_key)
    except (ValueError, StopIteration):
        return _symbolic_route(requested, requested_model, "invalid_environment_configuration")


def resolve_inference_route(db_path=None, *, current=None) -> InferenceRoute:
    """Take one persisted selection snapshot; explicit local never falls through to env.

    A missing database row is represented by updated_at=None. Preserve installations
    that used server env configuration before Model Manager was connected.
    """
    if current is None:
        from ..identity.store import get_provider_config
        current = get_provider_config(db_path)
    if current.get("updated_at") is None:
        return _environment_route()
    provider = current.get("provider")
    if provider == "local_symbolic_core":
        return _symbolic_route(provider, None, "symbolic_selected")
    if provider == "auto":
        return _environment_route()
    if provider not in LOCAL_PORTS:
        return _symbolic_route("unknown", None, "invalid_provider_selection")
    try:
        model = validate_model_id(current.get("model"))
    except ValueError:
        return _symbolic_route(provider, None, "model_required")
    try:
        url = local_chat_url(provider)
    except ValueError:
        return _symbolic_route(provider, model, "local_provider_disabled_or_invalid")
    return InferenceRoute(provider, model, provider, model, "openai", url)


def _usage_count(value):
    return value if type(value) is int and value >= 0 else 0


def _call_anthropic_llm(system, messages, route):
    import requests as http

    headers = {
        "Content-Type": "application/json",
        "anthropic-version": LLM_ANTHROPIC_VERSION,
    }
    if route.api_key:
        headers["x-api-key"] = route.api_key

    payload = {
        "model": route.model,
        "max_tokens": LLM_MAX_TOKENS,
        "system": system,
        "messages": [
            {"role": m["role"], "content": m["content"]}
            for m in messages
            if m.get("role") in ("user", "assistant") and m.get("content")
        ],
    }
    try:
        resp = http.post(route.url, headers=headers, json=payload, timeout=60,
                         allow_redirects=False)
        if resp.status_code != 200:
            logger.warning("Anthropic inference failed with HTTP %s", resp.status_code)
            return "", 0, 0
        data = resp.json()
        content = data.get("content", []) or []
        reply = "".join(block.get("text", "") for block in content if block.get("type") == "text").strip()
        usage = data.get("usage", {}) or {}
        return reply, _usage_count(usage.get("input_tokens")), _usage_count(usage.get("output_tokens"))
    except Exception:
        logger.warning("Anthropic inference unavailable")
        return "", 0, 0


# Small local models sometimes drift into another language in the middle of an answer.
_OTHER_SCRIPTS = re.compile(
    "[\u0370-\u03ff\u0400-\u052f\u0590-\u06ff\u0900-\u097f\u0e00-\u0e7f\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]{2,}")
_SAME_LANGUAGE = "\n\nReply only in the language of the user's latest message, from start to finish."


def _call_external_llm(system, messages, route=None):
    """Ask the resolved model. A local answer that drifts into another script is asked for once more."""
    route = route or _environment_route()
    if route.provider not in LOCAL_PORTS:
        return _request_llm(system, messages, route)
    system += _SAME_LANGUAGE
    first = _request_llm(system, messages, route, temperature=0.3)
    if not _OTHER_SCRIPTS.search(first[0]) or any(_OTHER_SCRIPTS.search(m.get("content") or "") for m in messages[-1:]):
        return first
    # A requested translation keeps its other script the second time, so the second answer stands.
    second = _request_llm(system, messages, route, temperature=0)
    return (second[0] or first[0], first[1] + second[1], first[2] + second[2])


def _request_llm(system, messages, route, temperature=None):
    """Execute exactly the resolved route; no credential leaks, redirects or retry to another model."""
    import requests as http

    if not route.url:
        return "", 0, 0
    if route.protocol == "anthropic":
        return _call_anthropic_llm(system, messages, route)

    headers = {"Content-Type": "application/json"}
    if route.api_key:
        headers["Authorization"] = f"Bearer {route.api_key}"
    payload = {
        "model": route.model, "max_tokens": LLM_MAX_TOKENS,
        "messages": [{"role": "system", "content": system}] + messages,
    }
    if temperature is not None:
        payload["temperature"] = temperature
    try:
        if route.provider in LOCAL_PORTS:
            resp = local_request("POST", route.url, headers=headers, json=payload, timeout=60)
        else:
            resp = http.post(route.url, headers=headers, json=payload, timeout=60,
                             allow_redirects=False)
        if resp.status_code != 200:
            logger.warning("Model inference failed with HTTP %s", resp.status_code)
            return "", 0, 0
        data = resp.json()
        choices = data.get("choices", [])
        if choices:
            reply = choices[0].get("message", {}).get("content", "")
            u = data.get("usage", {}) or {}
            return (reply.strip() if isinstance(reply, str) else "",
                    _usage_count(u.get("prompt_tokens")), _usage_count(u.get("completion_tokens")))
        return "", 0, 0
    except Exception:
        # Never return/log the upstream body, exception, authenticated URL or headers.
        logger.warning("Model inference unavailable")
        return "", 0, 0


# ═══════════════════════════════════════════════════════════════
#  MAIN PIPELINE
# ═══════════════════════════════════════════════════════════════

def process_message(db_path, message, user_id, session_id, mode="cyber", *, force_local=False, assistant_turn_ids: list[int] | None = None):
    """
    Full pipeline: safety → session → memory → context → reply → store.
    User turn is saved AFTER context is loaded to prevent duplication.
    """
    # Safety
    if asks_for_harm(message):
        return {"reply": "I cannot assist with harmful activities. I can help with defense, "
                         "security architecture, and lawful research. For example, I can explain how an attack "
                         "is detected, prevented and responded to.",
                "memories_added": [], "mode": mode, "engine": "safety"}

    now = utc_now()

    # Bind first, before reading conversation context or storing memory.
    bind_session(db_path, user_id, session_id, mode)

    # Extract and store memories
    extracted = extract_memories(message)
    for key, value in extracted:
        save_memory(db_path, user_id, key, value)

    # Load context BEFORE saving user turn (FIX #6: prevents duplication)
    memories = _load_memories(db_path, user_id)
    with get_db(db_path) as c:
        turns = c.execute(
            "SELECT t.role,t.content FROM turns AS t JOIN sessions AS s ON s.id=t.session_id "
            "WHERE t.session_id=? AND s.user_id=? ORDER BY t.id DESC LIMIT 12",
            (session_id, user_id),
        ).fetchall()
    recent_turns = [dict(t) for t in reversed(turns)]

    # NOW save user turn
    with get_db(db_path) as c:
        inserted = c.execute(
            "INSERT INTO turns (session_id,role,content,created_at) "
            "SELECT id,'user',?,? FROM sessions WHERE id=? AND user_id=?",
            (message, now, session_id, user_id),
        )
        if inserted.rowcount != 1:
            raise SessionOwnershipError("session is not available for this subject")

    # Generate reply
    start = time.time()
    engine_used = "local"
    tokens_in = tokens_out = 0

    # Keep thin meta Q&A on the symbolic core so follow-ups stay consistent even when an
    # external model is enabled but flaky, rate-limited, or verbose.
    _intent = _detect_intent(message, mode, recent_turns)
    _local_first = force_local or _intent in {
        "capabilities",
        "capabilities_followup",
        "self_knowledge",
        "vendor_comparison",
        "clarify",
        "identity",
        "ownership",
        "memory_query",
        "authorization_confirmation",
        "context_recovery",
        "greeting",
        "help",
        "learning_cycle",
        "scan_and_learning",
        "scan_request",
        "user_frustration",
        "financial_opt_out",
        "financial_cross_capabilities",
        "vuln_education",
        "vuln_education_followup",
    }

    route = resolve_inference_route(db_path)
    fallback_reason = route.reason if not route.url else None
    actual_provider = "local_symbolic_core"
    actual_model = None
    from .approved_context import load_approved_context, render_approved_context
    from .specialists import try_specialist_reply

    approved = {"facts": [], "persona_actions": []} if force_local else load_approved_context(db_path, mode)
    # These handlers accept only strict typed arithmetic or explicitly requested,
    # server-reviewed public evidence. A guard must never dispatch specialists.
    from .reviewed_relationships import load_reviewed_relationships, add_relation_provenance
    # The graph receives only an operator-reviewed local projection. The numeric
    # cache alone was previously passed to this entry point, leaving relation
    # paths unreachable. Never derive trusted facts from the request or LLM.
    relationship_facts, relationship_sources = (), {}
    # Policy and persistence use the original message. Only the exact typed
    # specialist parser may receive a separated salutation's remainder.
    specialist_message = _bounded_command_after_salutation(message)
    if not force_local and re.match(r"^evidence(?: path)?\s*:", specialist_message, re.I):
        relationship_facts, relationship_sources = load_reviewed_relationships(db_path, mode)
    specialist = None if force_local else add_relation_provenance(
        try_specialist_reply(specialist_message, approved_facts=approved["facts"],
                             evidence=relationship_facts), relationship_sources)
    specialist_details = {}
    if specialist is not None:
        reply = specialist["reply"]
        engine_used = specialist["engine"]
        specialist_details = {key: value for key, value in specialist.items() if key not in {"reply", "engine"}}
        actual_provider = "local_specialists"
        fallback_reason = "bounded_specialist"
    elif route.url and not _local_first:
        persona = PERSONAS.get(mode, PERSONAS["cyber"])
        sys_prompt = persona["system"]
        projection = render_approved_context(approved)
        if projection:
            sys_prompt += "\n\n" + projection
        if memories:
            sys_prompt += "\n\nUser memory:\n" + "\n".join(
                f"- {m['key']}: {m['value']}" for m in memories[:6])
        sys_prompt += "\n\n" + SAFETY_INSTRUCTIONS
        hist = [{"role": t["role"], "content": t["content"]} for t in recent_turns]
        hist.append({"role": "user", "content": message})
        reply, tokens_in, tokens_out = _call_external_llm(sys_prompt, hist, route)
        if reply:
            actual_provider, actual_model = route.provider, route.model
            engine_used = f"{actual_provider}:{actual_model}"
        else:
            reply = _local_reply(message, mode, memories, recent_turns, external_ready=False)
            engine_used = f"local ({route.provider} external failed)"
            fallback_reason = "inference_unavailable"
    else:
        reply = _local_reply(message, mode, memories, recent_turns, external_ready=bool(route.url))
        if route.url and _local_first:
            engine_used = "local (meta-routing)"
            fallback_reason = "policy_guard" if force_local else "deterministic_meta_route"
        elif force_local:
            fallback_reason = "policy_guard"

    inference = {**route.public(), "actual_provider": actual_provider,
                 "actual_model": actual_model, "fallback_reason": fallback_reason}
    latency_ms = int((time.time() - start) * 1000)

    # Save assistant turn and capture this request's committed row identity.
    with get_db(db_path) as c:
        row = c.execute(
            "INSERT INTO turns (session_id,role,content,tokens_in,tokens_out,latency_ms,created_at) "
            "SELECT id,'assistant',?,?,?,?,? FROM sessions WHERE id=? AND user_id=? RETURNING id",
            (reply, tokens_in, tokens_out, latency_ms, utc_now(), session_id, user_id)).fetchone()
        if row is None:
            raise SessionOwnershipError("session is not available for this subject")
    if assistant_turn_ids is not None:
        assistant_turn_ids.append(row["id"])

    audit(db_path, "chat", user_id, session_id, {
        "mode": mode, "engine": engine_used, "tokens_in": tokens_in, "tokens_out": tokens_out,
        "inference": inference,
        "specialist_trace": specialist_details.get("reasoning_trace", [])})
    log_event(db_path, "chat", "turn", session_id, {
        "user_id": user_id, "chars": len(message), "memories": extracted, "engine": engine_used})

    return {
        "reply": reply, "session_id": session_id, "user_id": user_id,
        "mode": mode, "engine": engine_used, "inference": inference, **specialist_details,
        "memories_added": [{"key": k, "value": v} for k, v in extracted],
        "latency_ms": latency_ms,
    }
