"""Private typed-fixture evidence resolver; deterministic, no external trust or model."""
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json,re
from typing import Tuple

ZERO="0"*64
HEX=re.compile(r"^[0-9a-f]{64}$")
DECISIONS=("supported","contradicted","insufficient","conflicting","unknown")
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode("utf-8")
def digest(x):return sha256(canonical(x)).hexdigest()
def ts(x):
    if not isinstance(x,str) or not x.endswith("Z"):raise ValueError("UTC timestamp required")
    v=datetime.fromisoformat(x[:-1]+"+00:00")
    if v.tzinfo!=timezone.utc:raise ValueError("UTC timestamp required")
    return v
def scalar(v):return type(v) in (str,int,bool)
def typed_equal(a,b):return type(a) is type(b) and a==b
def nonempty(v):return isinstance(v,str) and 0<len(v)<=256
def exact_scope(d):return (d["subject"],d["jurisdiction"],d["predicate"])
CLAIM_KEYS={"subject","jurisdiction","predicate","expected","as_of"}
FACT_KEYS={"record_id","source_id","subject","jurisdiction","predicate","kind","value","issued_at","valid_from","valid_until","supersedes_id","supersedes_sha256","source_sha256","confidence"}
REVIEW_KEYS={"record_id","record_sha256","reviewer_id","verification_state","reviewed_at"}
def validate_claim(c):
    if not isinstance(c,dict) or set(c)!=CLAIM_KEYS or not all(nonempty(c[k]) for k in ("subject","jurisdiction","predicate")) or not scalar(c["expected"]):raise ValueError("claim shape")
    ts(c["as_of"])
def validate_fact(r):
    if not isinstance(r,dict) or set(r)!=FACT_KEYS or not all(nonempty(r[k]) for k in ("record_id","source_id","subject","jurisdiction","predicate")):raise ValueError("record shape")
    if not isinstance(r["source_sha256"],str) or not HEX.fullmatch(r["source_sha256"]):raise ValueError("source fingerprint")
    if r["kind"] not in ("fact","explicit_missing") or (r["kind"]=="fact" and not scalar(r["value"])) or (r["kind"]=="explicit_missing" and r["value"] is not None):raise ValueError("value")
    issued,start=ts(r["issued_at"]),ts(r["valid_from"])
    if r["valid_until"] is not None and ts(r["valid_until"])<=start:raise ValueError("invalid validity interval")
    if r["supersedes_id"] is None:
        if r["supersedes_sha256"] is not None:raise ValueError("partial supersession")
    elif not nonempty(r["supersedes_id"]) or not isinstance(r["supersedes_sha256"],str) or not HEX.fullmatch(r["supersedes_sha256"]):raise ValueError("invalid link")
    # Confidence may be provided for display only; never used as proof.
    if r["confidence"] is not None and (type(r["confidence"]) is not int or not 0<=r["confidence"]<=100):raise ValueError("confidence range")
def validate_review(v):
    if not isinstance(v,dict) or set(v)!=REVIEW_KEYS or not nonempty(v["record_id"]) or not nonempty(v["reviewer_id"]) or not isinstance(v["record_sha256"],str) or not HEX.fullmatch(v["record_sha256"]) or v["verification_state"] not in ("fixture_verified","fixture_unverified"):raise ValueError("review shape")
    ts(v["reviewed_at"])
@dataclass(frozen=True)
class Ledger:
    # canonical serialized events prevent nested alias mutation; digest chain = integrity, not identity/authentication.
    events: Tuple[bytes,...]=()
    @property
    def head(self):return ZERO if not self.events else sha256(self.events[-1]).hexdigest()
    def append(self,kind,payload):
        if kind=="record":validate_fact(payload)
        elif kind=="review":validate_review(payload)
        else:raise ValueError("event kind")
        record_ids={e["payload"]["record_id"] for e in self.read() if e["kind"]=="record"}
        reviews={e["payload"]["record_id"] for e in self.read() if e["kind"]=="review"}
        if kind=="record" and payload["record_id"] in record_ids:raise ValueError("record ID already bound, append a new revision")
        if kind=="review" and (payload["record_id"] not in record_ids or payload["record_id"] in reviews):raise ValueError("review must bind an existing record only once")
        e={"seq":len(self.events)+1,"previous":self.head,"kind":kind,"payload":payload}
        return Ledger(self.events+(canonical(e),))
    def read(self,expected_head=None):
        last=ZERO;out=[];record_ids=set();review_ids=set()
        for i,b in enumerate(self.events,1):
            try:e=json.loads(b)
            except (ValueError,TypeError):raise ValueError("event JSON")
            if canonical(e)!=b or set(e)!={"seq","previous","kind","payload"} or type(e["seq"]) is not int or e["seq"]!=i or e["previous"]!=last:raise ValueError("ledger integrity")
            if e["kind"]=="record":
                validate_fact(e["payload"]);rid=e["payload"]["record_id"]
                if rid in record_ids:raise ValueError("duplicate record")
                record_ids.add(rid)
            elif e["kind"]=="review":
                validate_review(e["payload"]);rid=e["payload"]["record_id"]
                if rid not in record_ids or rid in review_ids:raise ValueError("orphan/duplicate review")
                review_ids.add(rid)
            else:raise ValueError("event kind")
            out.append(e);last=sha256(b).hexdigest()
        if expected_head is not None and last!=expected_head:raise ValueError("pinned head mismatch")
        return out
def resolve(claim,ledger,expected_head,trusted_reviewers):
    # Caller-provided expected head and trust registry must originate independently in a real deployment.
    # In this fixture they are synthetic, never actual signatures or source authentication.
    validate_claim(claim);cut=ts(claim["as_of"]);scope=exact_scope(claim)
    if not isinstance(expected_head,str) or not HEX.fullmatch(expected_head):raise ValueError("explicit pinned ledger head required")
    def result(decision,reason,selected=(),excluded=()):
        payload={"decision":decision,"reason":reason,"claim_sha256":digest(claim),"ledger_head_sha256":expected_head,"as_of":claim["as_of"],"evidence":sorted(selected,key=lambda x:x["record_id"]),"excluded":sorted(excluded,key=lambda x:(x["record_id"],x["reason"])),"trust_scope":"synthetic review assertions only; no actual signature verification"}
        return dict(payload,receipt_sha256=digest(payload))
    try:events=ledger.read(expected_head)
    except (ValueError,TypeError,KeyError):return result("unknown","ledger_integrity_failure")
    records={e["payload"]["record_id"]:e["payload"] for e in events if e["kind"]=="record"}
    reviews={e["payload"]["record_id"]:e["payload"] for e in events if e["kind"]=="review"}
    excluded=[];eligible={};uncertain=[]
    def reject(r,why):excluded.append({"record_id":r["record_id"],"record_sha256":digest(r),"reason":why})
    def ref(r,review):
        return {"record_id":r["record_id"],"source_id":r["source_id"],"source_sha256":r["source_sha256"],"record_sha256":digest(r),"review_sha256":digest(review),"kind":r["kind"],"value":r["value"]}
    for rid,r in records.items():
        if exact_scope(r)!=scope:reject(r,"different_scope");continue
        if ts(r["issued_at"])>cut or ts(r["valid_from"])>cut:reject(r,"future");continue
        expired=r["valid_until"] is not None and ts(r["valid_until"])<=cut
        v=reviews.get(rid)
        trusted=(v is not None and v["reviewer_id"] in trusted_reviewers and v["verification_state"]=="fixture_verified" and
                 v["record_sha256"]==digest(r) and ts(r["issued_at"])<=ts(v["reviewed_at"])<=cut)
        if not trusted:
            reject(r,"review_missing_untrusted_or_mismatched")
            if not expired:uncertain.append(rid)
            continue
        eligible[rid]=(r,v,expired)
    # A reviewed revision can supersede exactly one older same-source same-scope record by digest.
    superseded=set()
    for rid,(r,v,expired) in eligible.items():
        oldid=r["supersedes_id"]
        if oldid is None:continue
        old=eligible.get(oldid)
        if old is None or oldid==rid or digest(old[0])!=r["supersedes_sha256"] or old[0]["source_id"]!=r["source_id"] or exact_scope(old[0])!=scope or ts(old[0]["issued_at"])>=ts(r["issued_at"]):
            reject(r,"invalid_supersession")
            uncertain.append(rid);continue
        superseded.add(oldid)
    if uncertain:return result("unknown","relevant_untrusted_or_invalid_revision",excluded=excluded)
    pos=[];neg=[];missing=[]
    for rid,(r,v,expired) in eligible.items():
        if rid in superseded:reject(r,"superseded");continue
        if expired:reject(r,"expired");continue
        e=ref(r,v)
        if r["kind"]=="explicit_missing":missing.append(e)
        elif typed_equal(r["value"],claim["expected"]):pos.append(e)
        else:
            # A distinct value is contradiction ONLY for a same-type single-valued typed predicate.
            if type(r["value"]) is not type(claim["expected"]):return result("unknown","predicate_type_mismatch",excluded=excluded)
            neg.append(e)
    if pos and neg:return result("conflicting","current_reviewed_facts_disagree",pos+neg,excluded)
    if pos:return result("supported","current_reviewed_fact_matches",pos,excluded)
    if neg:return result("contradicted","current_reviewed_fact_differs",neg,excluded)
    return result("insufficient","no_current_reviewed_fact",missing,excluded)
def verify_receipt(r):
    return isinstance(r,dict) and isinstance(r.get("receipt_sha256"),str) and digest({k:v for k,v in r.items() if k!="receipt_sha256"})==r["receipt_sha256"]
