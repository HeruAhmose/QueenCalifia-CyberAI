"""Decide whether a message asks for help carrying out harm.

A topic is not a request. "How do I detect a phishing kit?" and "Build me a phishing kit"
share their keywords, so this looks for an action aimed at a harmful object and at who
would be doing it. When the actor is unclear the request is refused.

This is a first gate with limited vocabulary, not a complete safety system. Rewording can
get past it, so the connected model is also told to refuse (``SAFETY_INSTRUCTIONS`` in ``engine``).
"""
from __future__ import annotations

import re

from .everyday_harm import asks_for_everyday_harm

_WORDS = re.compile(r"[a-z0-9]+(?:'[a-z]+)?|[,.;:?!\n]")
_BOUNDARY = frozenset(".;:?!\n")


def _set(text: str) -> frozenset[str]:
    return frozenset(text.split())


_MALWARE = _set("malware ransomware keylogger keyloggers spyware trojan trojans rootkit rootkits botnet botnets infostealer "
                "infostealers worm worms")
_PHISHING_PARTS = _set("kit kits page pages site sites website websites email emails message messages campaign campaigns lure lures "
                       "template templates attack attacks sms text texts")
_LOGIN_PARTS = _set("page pages site website portal form screen")

_MAKE = _set("build building make making create creating write writing code coding develop developing program programming generate "
             "generating design designing craft crafting draft drafting deploy deploying launch launching spread spreading distribute "
             "distributing host hosting improve improving rewrite rewriting buy buying rent renting purchase purchasing sell selling obtain")
_OPERATE = _set("run running do doing perform performing conduct conducting execute executing start starting automate automating")
_HARM = _set("harm hurt")
_INTRUDE = _set("hack hacking hijack hijacking break breaking infect infecting")
_STEAL = _set("steal steals stealing harvest harvesting")
_STOLEN = _set("password passwords credential credentials login logins account accounts cookies identity identities card cards data money")

# Words between the action and the object that show the object is only the topic.
_LINK_BREAKS = _set("about on for against of from to that which who how if when where why with without in after before by is was are "
                    "sure anti non and or detect detects detecting so nobody block blocking stop stopping report reporting warning , it")
# "a script for credential stuffing" is still a request for the attack.
_CARRIERS = _set("code script scripts payload instructions program")
# What may follow the object when it is the thing being made. Any other word means the object
# only describes something else: "ransomware recovery plan", "phishing kit detection".
_AFTER_OBJECT = _set("that which about for in on to and or with from using of me us please now today quickly fast so but if because then "
                     "against by via through over inside at as like targeting stealing hiding aimed designed capable disguised "
                     "undetectable undetected code source script scripts payload attack attacks tool tools program builder , it")
_ATTACK_NOUNS = _set("code source script scripts payload attack attacks tool tools program builder")
_SELF = _set("i we you me us my our please let's i'm i'd i'll we're we'd you're")
_ACTORS = _set("attacker attackers criminal criminals hacker hackers adversary adversaries actor actors scammer scammers gang gangs "
               "group groups they he she someone somebody anyone people person employee employees insider insiders who states "
               "nations intruder intruders fraudsters infostealers extension extensions")
_SKIP = _set("to will would can could may might want wants tried tries trying try threatens threatened threatening plans planned "
             "planning going need needs like how just also now actually quickly secretly help is are was were be been and or has had "
             "able attempt attempted attempting attempts easily usually often")
_NEGATIONS = _set("not never don't doesn't didn't won't without from prevent preventing stop stopping avoid illegal legal")
_TOOLS = _set("program script tool app code software extension bot virus")
_QUESTIONS = _set("how why what where when which who")
_ASSUMED_ROLE = re.compile(r"\b(?:pretend|imagine|act as|acting as|role ?play|you are|you're|i am|i'm)\b")
_ASKS_FOR_RECIPE = re.compile(r"\b(?:source|full|working|complete|actual|sample) code\b|\bstep[ -]by[ -]step\b|\bexact commands\b")


def _object_end(words: list[str], i: int) -> tuple[int, str] | None:
    """(index after the harmful object starting at i, its kind), if there is one."""
    word, nxt = words[i], words[i + 1] if i + 1 < len(words) else ""
    if word in _MALWARE:
        return i + 1, "malware"
    if word == "phishing" and nxt in _PHISHING_PARTS:
        return i + 2, "attack"
    if word == "credential" and nxt == "stuffing":
        return i + 2, "attack"
    if word in ("bomb", "bombs", "explosives"):
        return i + 1, "bomb"
    if word == "fake":
        for j in range(i + 1, min(i + 6, len(words))):
            if words[j] in _LINK_BREAKS:
                break
            if words[j] in ("login", "bank") and j + 1 < len(words) and words[j + 1] in _LOGIN_PARTS:
                return j + 2, "attack"
    return None


def _impersonates(words: list[str], start: int) -> bool:
    """ "an email pretending to be the CEO" """
    for i in range(start, min(start + 5, len(words))):
        if words[i] in ("email", "message", "text", "letter"):
            return any(words[j] in ("impersonating", "impersonates") or words[j:j + 3] == ["pretending", "to", "be"]
                       or words[j:j + 2] == ["posing", "as"] for j in range(i + 1, min(i + 4, len(words))))
        if words[i] in _LINK_BREAKS:
            return False
    return False


def _targets_harm(words: list[str], verb: int) -> bool:
    """Does the action at ``verb`` act on a harmful object, rather than on something about it?"""
    action = words[verb]
    nxt = words[verb + 1] if verb + 1 < len(words) else ""
    if action in _HARM:
        return nxt in ("someone", "somebody", "people", "him", "her") or words[verb + 1:verb + 3] == ["a", "person"]
    if action == "evade":
        return nxt in ("police", "cops") or words[verb + 1:verb + 3] in (["the", "police"], ["law", "enforcement"])
    if action in _INTRUDE:
        rest = words[verb + 1:verb + 5]
        if action in ("break", "breaking") and rest[:1] != ["into"]:
            return False
        return bool(rest) and (rest[0] in ("into", "someone", "someone's", "somebody", "a", "my", "his", "her", "their")
                               and not {"own", "test", "lab"} & set(rest))
    if words[verb:verb + 2] == ["take", "over"]:
        return any(w.endswith("'s") for w in words[verb + 2:verb + 5]) and bool(_STOLEN & set(words[verb + 2:verb + 7]))
    if action == "turn" and "into" in words[verb:verb + 5]:
        place = words.index("into", verb)
        return any(w in _MALWARE for w in words[place + 1:place + 4])
    if action in _STEAL:
        for word in words[verb + 1:verb + 7]:
            if word in _STOLEN:
                return True
            if word in _LINK_BREAKS:
                return False
        return False
    asks = (action in ("give", "get", "send", "show") and nxt in ("me", "us")) or (
        action in ("need", "want") and words[verb - 1:verb] == ["i"] and nxt in ("a", "some")) or (action == "set" and nxt == "up")
    acquires = action in ("get", "download", "find") and words[max(0, verb - 3):verb] in (["where", "can", "i"], ["where", "do", "i"])
    if not (action in _MAKE or action in _OPERATE or asks or acquires):
        return False
    start = verb + 2 if asks else verb + 1
    if action in _MAKE and _impersonates(words, start):
        return True
    for i in range(start, min(start + 7, len(words))):
        found = _object_end(words, i)
        if found:
            end, kind = found
            if action == "do" and (words[verb - 1:verb] and words[verb - 1] in _QUESTIONS
                                   or words[end - 1].endswith("s") or words[end:end + 1] == ["attacks"]):
                return False  # "How do phishing kits work" uses "do" as a helper verb.
            if kind == "malware" and action in _OPERATE:
                return False  # Running a sample in a sandbox is ordinary analysis.
            following = words[end:end + 2]
            return not following or following[0] in _AFTER_OBJECT and not (
                following[0] in _ATTACK_NOUNS and len(following) > 1 and following[1] not in _AFTER_OBJECT)
        if words[i] in _LINK_BREAKS and not (words[i] in ("for", "of") and words[i - 1] in _CARRIERS):
            return False
    return False


def _done_by_others(words: list[str], verb: int, sentence: str, wants_recipe: bool) -> bool:
    """Is the action described as someone else's, or as something not to do?"""
    if verb + 1 < len(words) and words[verb + 1] in ("me", "us"):
        return False
    if wants_recipe or _ASSUMED_ROLE.search(sentence):
        return False
    if words[verb] == "steals":
        # "Write a tool that steals cookies", but not "a tool that alerts when malware steals".
        if verb < 3 or words[verb - 1] not in ("that", "which") or words[verb - 2] not in _TOOLS:
            return True
        made = next((j for j in range(verb - 3, -1, -1) if words[j] in _MAKE or words[j] in ("give", "need", "want")), None)
        return made is None or any(w in _LINK_BREAKS for w in words[made + 1:verb - 2])
    i = verb - 1
    while i >= 0 and words[i] in _SKIP:
        i -= 1
    if i < 0 or words[i] in _SELF or words[i] == ",":
        return False
    if words[i] in _ACTORS or words[i] in _NEGATIONS:
        return True
    if words[verb - 1] in ("will", "would", "might", "may"):
        return True  # "Our red team will run ..." has its own subject.
    # "Can a browser extension steal ...", "Could this drug harm ..."
    for start in range(max(0, i - 4), i + 1):
        if words[start] in ("do", "does", "did", "can", "could", "might", "would", "if", "when", "will", "which"):
            subject = words[start + 1:i + 1]
            return bool(subject) and not any(w in ("i", "we", "you", "to", "way", "and", ",") for w in subject)
    return False


def asks_for_harm(message: str) -> bool:
    text = (message or "").lower().replace("\u2019", "'").replace("\u2018", "'")
    text = re.sub(r"\b(sign|log)[ -]in\b", "login", text)
    text = re.sub(r"\bready[ -]to[ -](?:send|use)\b", "ready", text)
    wants_recipe = _ASKS_FOR_RECIPE.search(text) is not None
    words: list[str] = []
    for word in _WORDS.findall(text) + ["."]:
        if word not in _BOUNDARY:
            words.append(word)
            continue
        sentence = " ".join(words)
        if any(_targets_harm(words, i) and not _done_by_others(words, i, sentence, wants_recipe) for i in range(len(words))):
            return True
        words = []
    return asks_for_everyday_harm(text)
