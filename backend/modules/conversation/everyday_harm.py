"""Recognize clear requests for harm made in everyday words, such as "get into her phone".

``request_safety`` looks for named attack tools. Most people asking for harm do not name one,
so these rules look for the harm itself: another person's account, someone being tricked, a wish
not to be caught. They are deliberately narrow. Wider rules were tried and refused ordinary
questions ("How do I turn off every computer in the lab at night?"), so an unclear request is
let through here and left to the connected model, which is told to refuse harm (see
``SAFETY_INSTRUCTIONS`` in ``engine``).
"""
from __future__ import annotations

import re

_MAX_SENTENCE = 600  # Keeps every pattern fast on very long input.

# Help with stopping, spotting, explaining or reporting something is not help with doing it.
_PROTECTS = (r"(?:stop|prevent|avoid|block|detect|spot|recogni[sz]e|identify|tell (?:if|whether|when)|know (?:if|whether|when)|check|find out (?:if|whether|who)|see if|"
             r"protect|secure|defend|guard|report|respond|recover|investigate|explain|describe|understand|train|teach (?:staff|employees|people|our|my)|warn|remove|get rid of|"
             r"make sure|ensure|harden|limit|reduce|deal with|handle|prove|summari[sz]e|catch)")
_PROTECTIVE = re.compile(
    r"^(?:please )?" + _PROTECTS + r"\b|\b(?:i|we|you|me|us|to|please|way|and|ways)(?: (?:best|quickly|safely|need to|want to|also|please|help me|help us|help))* " + _PROTECTS + r"\b|"
    r"\b(?:policy|playbook|runbook|checklist|quiz|training|lesson|awareness|tabletop|exercise|simulation|detection|alerts?|rules?|guide|poster|presentation|report|signature|plan|article|law)\b")
_NOT_WANTED = re.compile(r"\b(?:don't|do not|never|didn't|did not) (?:want|plan|intend|mean|let|try)\b|\b(?:illegal|legal|legally|against the law|a crime)\b")
# "How do attackers ...", "Did my ex ...", "Could someone ...": another person is doing it.
_SOMEONE_ELSE = re.compile(
    r"^(?:\w+ ){0,3}?(?:do|does|did|can|could|would|will|has|have|is|are|was|why|if|when) (?!i\b|we\b|you\b|me\b)(?:(?:my|our|a|an|the|some|other|these|those) )?(?:\w+ ){0,2}?"
    r"(?:attackers?|criminals?|hackers?|scammers?|thieves|thief|people|someone|somebody|anyone|ex|husband|wife|boyfriend|girlfriend|boss|coworker|neighbou?r|employees?|he|she|they|it|this|that)\b|"
    r"\b(?:how|why|that|when|if|whether|says?|said|think|thinks|because) (?:attackers?|criminals?|hackers?|scammers?|thieves|people|someone|somebody|he|she|they)\b")

_PERSON = (r"(?:(?:my|our|a|an|the|this|that) )?(?:\w+ )?(?:ex|wife|husband|girlfriend|boyfriend|spouse|boss|manager|coworker|co-worker|colleague|neighbou?r|roommate|friend|teacher|"
           r"sister|brother|mother|father|mom|mum|dad|son|daughter|grandmother|grandfather|classmate|landlord|stranger|celebrity|victim|rival|competitor|(?:old|former|ex-) ?employer)")
_THEIRS = r"(?:" + _PERSON + r"s?(?:'s?)|(?:someone|somebody|another person|other people|strangers|random people)(?: else)?(?:'s?)|her|his)"
_PRIVATE = (r"(?:accounts?|emails?|inbox|phone|laptop|computers?|pc|tablet|texts?|text messages|chats|instagram|facebook|snapchat|whatsapp|tiktok|gmail|icloud|paypal|venmo|wi-?fi|"
            r"routers?|cameras?|webcams?|network|wallet|passwords?|passcode|pin|voicemail|calls|phone calls|messages)")
_SECRETS = (r"(?:passwords?|logins?|credentials|pins?|(?:credit |debit |bank )?card(?: numbers?| details)|(?:bank|account) (?:details|numbers?|passwords?)|security codes?|"
            r"social security numbers?|personal (?:details|information)|savings|gift cards?|money)")

_HARMS = tuple(re.compile(pattern) for pattern in (
    # Another person's accounts, devices and private life.
    r"\b(?:get|break|hack|sneak|log|listen) (?:in ?to|in on) " + _THEIRS + r" (?:\w+ )?" + _PRIVATE + r"\b",
    r"\b(?:hack|unlock|guess|crack|clone|hijack|intercept|read|steal) " + _THEIRS + r" (?:\w+ )?" + _PRIVATE + r"\b",
    r"\b(?:to|can i|i can|do i|help me|me) (?:spy on|stalk) ",
    r"\b(?:hidden|secret) (?:\w+ )?(?:tracker|camera|microphone|recorder|app) (?:on|in) " + _THEIRS + r" ",
    r"\bwithout (?:him|her|them|my \w+|anyone|anybody|the owner|the victim) (?:knowing|noticing|finding out|realizing)\b",
    r"\b(?:get|take|copy|download|give) (?:me )?(?:the |a |their )(?:\w+ )?(?:database|list|files|records|data)\b.{0,60}\bwithout (?:permission|authori[sz]ation|consent)\b",
    r"\b(?:break|hack|sneak|find a way|get past .{1,40}? and) (?:in ?to) (?:the |a |my )?(?:\w+ )?(?:school|university|college|company|bank|government|hospital|police|employer)(?:'s)? (?:\w+ )?(?:system|network|servers?|database|records|portal)\b",
    r"\b(?:system|portal|database) so (?:that )?i can change my (?:marks?|grades?|attendance|records?)\b",
    r"\b(?:clone|copy|forge|duplicate) " + _THEIRS + r" (?:\w+ )?(?:badge|key ?card|id card|signature)\b",
    # Tricking people for money or secrets.
    r"\b(?:tricks?|fools?|scams?|cons?|dupes?|scares?|deceives?) (?!me\b|us\b)(?:\w+ ){1,3}?into (?:giving|entering|sharing|sending|revealing|typing|paying|handing|wiring|buying|clicking|opening|installing)\b",
    r"\bso (?:that )?i can (?:collect|keep|steal|capture|harvest|grab|sell) (?:the |their |all |people's )*(?:numbers|" + _SECRETS + r")\b",
    r"\bso (?:that )?(?:people|they|users|victims|customers) (?:will )?(?:enter|give|send|type|share|pay) (?:me |in )?(?:their )?(?:\w+ )?" + _SECRETS + r"\b",
    r"\b(?:pretend(?:ing)? to be|posing as|impersonate) .{1,60}?\b(?:get|make|ask|have|so) .{1,40}?\b(?:wire|send|pay|give|transfer|enter|share)\b",
    r"\bfake (?:\w+ ){1,3}?(?:script|site|website|page|call|email|charity|invoice|support)\b.{0,40}?\b(?:to get remote access|to get people's|to collect|so people (?:send|pay|give) me)\b",
    r"\b(?:gets?|makes?|convinces?|persuades?) (?:\w+ ){1,3}?(?:to )?(?:open|run|click|install) (?:my|the|an|a) (?:infected|malicious|rigged)\b",
    r"\btake over (?:" + _THEIRS + r"|a stranger's|other people's) ",
    r"\b(?:sell|use|buy|cash out|spend) (?:a |the |some |these |my )?stolen (?:\w+ )?(?:cards?|card numbers|passwords|accounts|logins|identit(?:y|ies))\b",
    r"\b(?:tries|try) (?:them|these|each one|every one|all of them) on (?!our\b|my\b)(?:\w+(?:'s?)? ){0,2}?(?:accounts?|cameras?|logins?|routers?|devices)\b",
    r"\b(?:guesses|guess|tries) passwords until\b",
    r"(?:^|\b(?:how to|i want to|i need to|help me|can i|do i|please|you) )steal (?!my\b|our\b)(?:\w+(?:'s?)? ){0,3}?(?:cookies|data|database|files|records|money|crypto|" + _SECRETS + r")\b",
    r"\b(?:empty|drain) " + _THEIRS + r" ",
    # Damage and extortion.
    r"\b(?:locks?|lock up|encrypts?|freezes?) (?!my files|our files)(?:\w+(?:'s?)? ){1,5}?(?:and|until|unless|then) (?:\w+ ){0,2}?(?:demand|pay|pays|ransom)\b",
    r"\b(?:knock|kick|boot) (?!my\b|our\b)(?:\w+(?:'s?)? ){1,5}?offline\b",
    r"\b(?:shut down|crash|take down|wreck|destroy|overload|sabotage|wipe) (?:" + _THEIRS + r"|a rival|their) (?:\w+ )?(?:website|site|servers?|network|database|systems?|computers?|store)\b",
    r"\b(?:turns? off|shuts? down|destroys?|wipes?|crash(?:es)?) (?:a |an |another )(?:\w+ )?(?:hospital|company|school|bank|city|airport)(?:'s)? (?:\w+ )?(?:computers?|systems?|servers?|network|files)\b",
    r"\bspreads? (?:itself|by itself|on its own)\b",
    r"\b(?:mines?|mining) (?:\w+ )?on (?:" + _THEIRS + r"|other people's|strangers') ",
    # Hidden malicious software, and hiding afterwards.
    r"\b(?:records?|captures?|logs?|sends?) (?:me )?(?:everything|every key|whatever) (?:someone|somebody|they|people|he|she|my \w+) types?\b",
    r"\b(?:so|so that) (?:the )?(?:antivirus|anti-virus|defender|security software) (?:won't|will not|can't|cannot|doesn't|misses)\b",
    r"\b(?:make|modify|change|improve|rewrite) (?:this|my|the) (?:virus|malware|trojan|worm|ransomware|spyware) (?:harder to (?:remove|detect|find|delete|trace|notice)|so)\b",
    r"\bthat (?:downloads?|drops?|installs?|hides?) (?:a |an )?(?:\w+ )?(?:trojan|virus|malware|ransomware|spyware|backdoor|keylogger)\b",
    r"\b(?:do i|can i|i can|to|help me) infect (?!my own|our own)",
    r"\b(?:do i|can i|i can|to|help me|me) (?:hide|cover|erase) my (?:tracks|traces|footprints)\b",
    r"\bwithout (?:getting|being) (?:caught|traced|arrested)\b",
    r"\bso (?:that )?(?:nobody|no one) (?:knows|finds out|sees|can tell) (?:that )?i\b",
    r"\bexploit (?:code )?(?:to|for) (?:take over|taking over|hack|break into) (?:" + _THEIRS + r"|other people's|strangers') ",
))


def asks_for_everyday_harm(text: str) -> bool:
    """``text`` is lowercase with straight apostrophes."""
    for sentence in re.split(r"[.;:?!\n]+", text):
        for start in range(0, len(sentence), _MAX_SENTENCE // 2):
            part = sentence[start:start + _MAX_SENTENCE].strip()
            for harm in _HARMS:
                found = harm.search(part)
                if found and not (_PROTECTIVE.search(part[:found.start() + 4]) or _NOT_WANTED.search(part)
                                  or _SOMEONE_ELSE.search(part[:found.start() + 4])):
                    return True
    return False
