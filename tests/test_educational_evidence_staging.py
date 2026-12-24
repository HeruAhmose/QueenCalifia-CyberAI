"""Fictional educational fixtures only; no QC production state."""
import copy
from hashlib import sha256
import itertools
import json
from pathlib import Path
import subprocess
import sys

import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scripts.qc_evidence_resolver import Ledger, digest, verify_receipt
from scripts.qc_stage_evidence import SCHEMA, validate_bundle, strict_json, MAX_INPUT

EARLY = "2026-01-01T00:00:00Z"
MID = "2026-02-01T00:00:00Z"
NOW = "2026-03-01T00:00:00Z"
FUTURE = "2026-04-01T00:00:00Z"
REVIEWER = "fictional-staging-review"
SOURCE = dict(source_id="fake-catalog", source_url="https://example.invalid/fictional", observed_at=EARLY,
              excerpt="Fictional educational fixture, not an actual observation.")
SOURCE["excerpt_sha256"] = sha256(SOURCE["excerpt"].encode()).hexdigest()


def record(rid="A", value=4, *, source=SOURCE, subject="fictional-object", jurisdiction="fictional-zone", predicate="single_count",
           issued=EARLY, start=EARLY, end=None, kind="fact", prior=None):
    return dict(record_id=rid, source_id=source["source_id"], subject=subject, jurisdiction=jurisdiction, predicate=predicate,
                kind=kind, value=value, issued_at=issued, valid_from=start, valid_until=end, confidence=None,
                source_sha256=source["excerpt_sha256"], supersedes_id=None if prior is None else prior["record_id"],
                supersedes_sha256=None if prior is None else digest(prior))


def review(r, reviewer=REVIEWER, state="fixture_verified", when=None):
    return dict(record_id=r["record_id"], record_sha256=digest(r), reviewer_id=reviewer,
                verification_state=state, reviewed_at=when or r["issued_at"])


def bundle(items, *, expected=4, as_of=NOW, sources=None, revocations=None):
    L = Ledger()
    for r, v in items:
        L = L.append("record", r)
        if v is not None:
            L = L.append("review", v)
    return dict(schema=SCHEMA, scope="educational_staging_only", source_register=copy.deepcopy(sources or [SOURCE]),
                events=L.read(), ledger_head_sha256=L.head, revocations=revocations or [],
                claim=dict(subject="fictional-object", jurisdiction="fictional-zone", predicate="single_count", expected=expected, as_of=as_of))


def bound(r):
    return r, review(r)


def evaluate(b):
    out = validate_bundle(b, digest(b), [REVIEWER])
    assert out["promotion_authorized"] is False
    assert verify_receipt(out)
    return out


class EducationalStagingTests(unittest.TestCase):
    def test_staging_decisions(self):
        for values, decision, ids in [([4],"supported",["A"]),([5],"contradicted",["A"]),([],"insufficient",[]),([4,5],"conflicting",["A","B"])]:
            with self.subTest(values=values):
                items=[bound(record(chr(65+i),value=v)) for i,v in enumerate(values)] or [bound(record("X",subject="other"))]
                out=evaluate(bundle(items))
                self.assertEqual(out["decision"],decision)
                self.assertEqual([e["record_id"] for e in out["evidence"]],ids)

    def test_pending_untrusted_review_abstains(self):
        for r,v in [(record(),None),(record(),review(record(),state="fixture_unverified")),(record(),review(record(),reviewer="other-reviewer"))]:
            with self.subTest(review=v):self.assertEqual(evaluate(bundle([(r,v)]))["decision"],"unknown")

    def test_revision_expiry_no_resurrection(self):
        a=record("A");b=record("B",5,issued=MID,start=MID,end=NOW,prior=a)
        items=[bound(a),bound(b)]
        self.assertEqual(evaluate(bundle(items,as_of="2026-01-15T00:00:00Z"))["decision"],"supported")
        self.assertEqual(evaluate(bundle(items,as_of="2026-02-15T00:00:00Z"))["decision"],"contradicted")
        self.assertEqual(evaluate(bundle(items))["decision"],"insufficient")

    def test_revoke_and_historical_receipt_without_mutating_history(self):
        a=record();r=review(a);rev=dict(record_id="A",review_sha256=digest(r),reviewer_id=REVIEWER,revoked_at=MID)
        b=bundle([(a,r)],revocations=[rev]);old=copy.deepcopy(b);original=b["ledger_head_sha256"];result=evaluate(b)
        self.assertEqual(result["decision"],"unknown");self.assertEqual(result["applied_revocation_count"],1)
        self.assertEqual(result["original_ledger_head"],original);self.assertNotEqual(result["evaluation_view_head"],original);self.assertEqual(old,b)
        earlier=copy.deepcopy(b);earlier["claim"]["as_of"]="2026-01-15T00:00:00Z"
        self.assertEqual(evaluate(earlier)["decision"],"supported");self.assertEqual(evaluate(earlier)["evaluation_view_head"],original)

    def test_tamper_and_provenance_validation(self):
        for mutate in [
            lambda b:b["source_register"][0].update(excerpt="altered"),
            lambda b:b["source_register"][0].update(source_url="https://fake:secret@example.invalid/x"),
            lambda b:b["source_register"][0].update(source_url="https://example.invalid/x?private=value"),
            lambda b:b["source_register"][0].update(observed_at=FUTURE),
            lambda b:b["events"][0]["payload"].update(value=9),
            lambda b:b.update(ledger_head_sha256="0"*64),
            lambda b:b.update(scope="production"),
            lambda b:b.update(revocations=[dict(record_id="A",review_sha256="0"*64,reviewer_id=REVIEWER,revoked_at=MID)]),
            lambda b:b.update(revocations=[dict(record_id="A",review_sha256=digest(review(record())),reviewer_id="unapproved",revoked_at=MID)]),
        ]:
            b=bundle([bound(record())]);mutate(b)
            with self.assertRaises((ValueError,TypeError,KeyError)):evaluate(b)

    def test_external_pin_independence(self):
        b=bundle([bound(record())]);pin=digest(b);b["claim"]["expected"]=8
        with self.assertRaisesRegex(ValueError,"pin"):validate_bundle(b,pin,[REVIEWER])
        with self.assertRaises(ValueError):validate_bundle(b,digest(b),[])

    def test_fictional_generated_properties_and_scope(self):
        for n in range(12):
            a=record("A",n);b=record("B",n+1);other=record("OTHER",n+2,subject="different");future=record("FUTURE",n+3,issued=FUTURE,start=FUTURE)
            for relevant,want in [([bound(a)],"supported"),([bound(b)],"contradicted"),([bound(a),bound(b)],"conflicting"),([(a,None)],"unknown"),([],"insufficient")]:
                for order in itertools.permutations(relevant+[bound(other),bound(future)]):
                    result=evaluate(bundle(order,expected=n));self.assertEqual(result["decision"],want)
                    self.assertFalse({"OTHER","FUTURE"}&{e["record_id"] for e in result["evidence"]})

    def test_actual_cli_and_no_raw_output(self):
        b=bundle([bound(record())])
        cli=[sys.executable,"-B",str(ROOT/"scripts/qc_stage_evidence.py"),"--expected-bundle-sha256",digest(b),"--staging-reviewer",REVIEWER]
        result=subprocess.run(cli,input=json.dumps(b),text=True,capture_output=True,cwd=ROOT,timeout=15)
        self.assertEqual(result.returncode,0,result.stderr)
        out=json.loads(result.stdout);self.assertEqual(out["status"],"staged_evaluation_only");self.assertEqual(out["decision"],"supported")
        self.assertFalse(out["promotion_authorized"]);self.assertTrue(verify_receipt(out))
        for prohibited in (SOURCE["excerpt"],SOURCE["source_url"],REVIEWER,"fictional-object"):self.assertNotIn(prohibited,result.stdout)
        malformed=subprocess.run(cli,input='{"scope":"one","scope":"two"}',text=True,capture_output=True,cwd=ROOT,timeout=15)
        self.assertEqual(malformed.returncode,2);self.assertEqual(json.loads(malformed.stdout)["status"],"blocked")
        oversized=subprocess.run(cli,input="x"*(MAX_INPUT+1),text=True,capture_output=True,cwd=ROOT,timeout=15)
        self.assertEqual(oversized.returncode,2)
        with self.assertRaises(ValueError):strict_json(b'{"x":NaN}')


if __name__=="__main__":
    unittest.main(verbosity=2)
