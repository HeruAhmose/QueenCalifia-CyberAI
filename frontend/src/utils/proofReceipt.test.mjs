import test from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {readFileSync} from "node:fs";
import {assessProofReceipt,presentProofReceipt} from "./proofReceipt.mjs";
import {createConversationSession} from "./conversationSession.mjs";

const now="2026-01-02T00:00:00.000Z";
const request={message:"Evidence path: Atlas Building | located_in | part_of",mode:"research",now};
const hash=s=>createHash("sha256").update(s,"utf8").digest("hex");
const tuple=(i,subject,relation,object)=>{
  const record_id="r"+i,source_id="fixture"+i,sha256=hash(JSON.stringify([record_id,source_id,subject,relation,object]));
  return {subject,relation,object,records:[{record_id,source_id,sha256,reviewed_source:{
    record_id,source_id,source_url:"https://example.invalid/fixture/"+i,source_sha256:hash("synthetic source "+i),
    evidence_start:0,evidence_end:20,reviewed_at:"2026-01-01T00:00:00Z",expires_at:"2026-01-03T00:00:00Z",
    bundle_sha256:hash("synthetic bundle"),fact_sha256:sha256,review_id:String(i).padStart(32,"0"),review_digest:hash("synthetic review "+i)
  }}]};
};
function good(){
  const trace=[["input_router","matched"],["scope_guard","passed"],["provenance","passed"],
    ["entity_grounding","passed"],["evidence_retrieval","passed"],["conflict_review","passed"],
    ["relation_deduction","passed"],["independent_verification","passed"],["answer_synthesis","rendered"]]
    .map(([specialist,status],i)=>i===2?{specialist,status,eligible_records:2}:{specialist,status});
  return {reply:"Reviewed evidence supports: Fictional Union. Sources: fixture1, fixture2.",memories_added:[],
    engine:"local:specialists:evidence",proof_verified:true,specialist_status:"verified",reasoning_trace:trace,
    proof:{kind:"reviewed_relation_path",links:[tuple(1,"Atlas Building","located_in","Azure City"),tuple(2,"Azure City","part_of","Fictional Union")]}};
}

test("valid strict path recomputes exact tuple hashes and retains bounded reported provenance, never certifies source or semantics",async()=>{
  const response=good(),as=await assessProofReceipt(response,request);
  assert.equal(as.status,"consistent");
  assert.match(as.reason,/backend reports/i);assert.match(as.reason,/held\/unverified independently/);
  assert.match(as.reason,/not cryptographically authenticated/);
  assert.deepEqual(as.links.map(x=>x.object),["Azure City","Fictional Union"]);
  assert.equal(as.links[0].records[0].fact_sha256,response.proof.links[0].records[0].sha256);
  assert(!JSON.stringify(as).includes("source_text"));
  assert.equal((await assessProofReceipt(response,{...request,message:"Hello QC, please "+request.message})).status,"consistent");
});

const first=r=>r.proof.links[0].records[0];
const pr=r=>first(r).reviewed_source;
for(const [name,mutate,overrides] of [
  ["missing proof",r=>delete r.proof],["missing verified indicator",r=>delete r.proof_verified],
  ["false claim contradictory to supplied proof",r=>r.proof_verified=false],
  ["wrong status",r=>r.specialist_status="held"],["wrong engine",r=>r.engine="local:memory-recall"],
  ["missing trace",r=>delete r.reasoning_trace],["altered verification trace",r=>r.reasoning_trace[7].status="held"],
  ["too few reviewed records",r=>r.reasoning_trace[2].eligible_records=1],
  ["ordinary language request",()=>{}, {message:"Which country is Atlas Building in?"}],
  ["wrong request subject",()=>{}, {message:"Evidence path: Other Building | located_in | part_of"}],
  ["wrong request relation",()=>{}, {message:"Evidence path: Atlas Building | part_of | located_in"}],
  ["wrong mode",()=>{}, {mode:"cyber"}],
  ["mismatched path subject",r=>r.proof.links[0].subject="atlas building"],
  ["continuity mismatch",r=>r.proof.links[1].subject="Other City"],
  ["altered reply",r=>r.reply="Reviewed evidence supports: Other Union. Sources: fixture1, fixture2."],
  ["altered tuple",r=>r.proof.links[0].object="Different City"],
  ["altered tuple hash",r=>first(r).sha256="0".repeat(64)],
  ["altered tuple hash and reported fact hash",r=>{first(r).sha256="0".repeat(64);pr(r).fact_sha256=first(r).sha256;}],
  ["mismatch source record id",r=>pr(r).record_id="changed"],
  ["mismatch source id",r=>pr(r).source_id="changed"],
  ["insecure source URL",r=>pr(r).source_url="http://example.invalid/"],
  ["source URL with query",r=>pr(r).source_url="https://example.invalid/?x=1"],
  ["source URL with fragment",r=>pr(r).source_url="https://example.invalid/#test"],
  ["source URL with credential",r=>pr(r).source_url="https://fictional@example.invalid/"],
  ["source URL with misleading backslash",r=>pr(r).source_url="https://example.invalid/\\fake"],
  ["source URL with direction control",r=>pr(r).source_url="https://example.invalid/\u202eexample"],
  ["missing source digest",r=>delete pr(r).source_sha256],
  ["malformed source digest",r=>pr(r).source_sha256="nonmatching"],
  ["bundle cross-link mismatch",r=>pr(r).bundle_sha256=hash("different bundle")],
  ["malformed review digest",r=>pr(r).review_digest="bad"],
  ["missing review identity",r=>delete pr(r).review_id],
  ["invalid source span",r=>pr(r).evidence_end=pr(r).evidence_start],
  ["oversized source span",r=>pr(r).evidence_end=16385],
  ["expired review",r=>pr(r).expires_at=now],
  ["future review",r=>pr(r).reviewed_at="2026-01-03T00:00:00Z"],
  ["invalid calendar date",r=>pr(r).reviewed_at="2026-02-30T00:00:00Z"],
  ["duplicate record",r=>r.proof.links[0].records.push(structuredClone(first(r)))],
  ["cross-review id collision",r=>r.proof.links[1].records[0].reviewed_source.review_id=pr(r).review_id],
  ["unsupported proof kind",r=>r.proof={kind:"exact_rational",numerator:"7",denominator:"1"}],
  ["conditional semantic claim cannot certify",r=>r.semantic_interpretation_qualified=false],
]){
  test(name+" holds the receipt without proof data",async()=>{
    const response=good();mutate(response);
    const as=await assessProofReceipt(response,{...request,...overrides});
    assert.equal(as.status,"held");assert(!("links" in as));
  });
}

test("server Boolean and opaque valid-shaped source metadata do not authenticate a source, even if tuple hashes match",async()=>{
  const r=good();pr(r).source_url="https://different.example.invalid/fabricated";
  pr(r).source_sha256=hash("coherently edited but not available source");
  pr(r).review_digest=hash("coherently edited but not available review");
  const as=await assessProofReceipt(r,request);
  // There is no independent source snapshot or signature to distinguish a
  // plausible substitution. The tuple check is separate; source stays held.
  assert.equal(as.status,"consistent");assert.match(as.reason,/Source snapshot, approval authority, and semantic meaning are held\/unverified/);
});

test("historical receipt is explicitly held once its earliest reported review expires",async()=>{
  const response=good();
  response.proof.links[0].records[0].reviewed_source.expires_at="2026-01-02T00:00:01Z";
  const r=await assessProofReceipt(response,request);
  assert.equal(r.status,"consistent");assert.equal(r.checkedAt,"2026-01-02T00:00:00.000Z");
  assert.equal(presentProofReceipt(r,Date.parse(now)).status,"consistent");
  const expired=presentProofReceipt(r,Date.parse("2026-01-02T00:00:01Z"));
  assert.equal(expired.status,"held");assert(!("links" in expired));assert.match(expired.reason,/no longer current/);
});

test("ordinary response, explicit backend hold, unsupported arithmetic and conditional model receipt never claim independently verified",async()=>{
  assert.equal((await assessProofReceipt({reply:"ordinary",engine:"local:model"},request)).status,"not-returned");
  assert.equal((await assessProofReceipt({reply:"held",engine:"local:specialists:held",proof_verified:false,specialist_status:"held"},request)).status,"held");
  assert.equal((await assessProofReceipt({reply:"2+2 = 4 (exact).",engine:"local:specialists:arithmetic",proof_verified:true,specialist_status:"verified",proof:{kind:"exact_rational",numerator:"4",denominator:"1"}},request)).status,"held");
  assert.equal((await assessProofReceipt({reply:"conditional",status:"conditional_path_verified",answer_verified:false,semantic_interpretation_qualified:false,conditional_proof:good().proof},request)).status,"held");
});

const fixtureConfig={name:"Fixture",persona:"Fictional",welcome_message:"",capabilities:[]};
let i=0;
function controller(submit){return createConversationSession({credentialConfigured:true,randomUUID:()=>`fixture-${++i}`,now:()=>now,
  loadConfig:async()=>fixtureConfig,loadActive:async()=>({memories:[]}),submit});}
const send=async(s)=>{s.setMode(request.mode);s.setInput(request.message);await s.send();};

test("controller retains server reply with sanitized validated status; invalid receipt holds without replacing the answer",async()=>{
  const valid=controller(async()=>good());await send(valid);
  let messages=valid.getSnapshot().messages;assert.equal(messages.at(-1).text,good().reply);assert.equal(messages.at(-1).proofReceipt.status,"consistent");
  const bad=good();bad.proof.links[0].records[0].sha256="0".repeat(64);
  const held=controller(async()=>bad);await send(held);
  messages=held.getSnapshot().messages;assert.equal(messages.at(-1).text,bad.reply);assert.equal(messages.at(-1).proofReceipt.status,"held");
  assert(!("links" in messages.at(-1).proofReceipt));assert.equal(held.getSnapshot().err,"");
});

test("late proof hash cannot publish in a retired credential epoch",async t=>{
  const descriptor=Object.getOwnPropertyDescriptor(globalThis,"crypto");
  const native=globalThis.crypto;let release,start;
  const started=new Promise(r=>start=r);
  Object.defineProperty(globalThis,"crypto",{configurable:true,value:{subtle:{digest:(...args)=>{
    start();return new Promise(resolve=>{release=async()=>resolve(await native.subtle.digest(...args));});
  }}}});
  t.after(()=>{if(descriptor)Object.defineProperty(globalThis,"crypto",descriptor);else delete globalThis.crypto;});
  const r=good();r.proof.links=r.proof.links.slice(0,1);r.reply="Reviewed evidence supports: Azure City. Sources: fixture1.";
  const s=controller(async()=>r);s.setMode("research");s.setInput("Evidence path: Atlas Building | located_in");
  const p=s.send();await started;s.close();await release();await p;
  assert.deepEqual(s.getSnapshot().messages,[]);assert.equal(s.getSnapshot().closed,true);
});

test("actual console wiring renders bounded status, not a raw verified flag or executable citation",()=>{
  const s=readFileSync(new URL("../QueenCalifia_Unified_Command_Dashboard.jsx",import.meta.url),"utf8");
  const a=s.indexOf('data-testid="qc-proof-receipt"'),b=s.indexOf("{busy&&",a);assert(a>=0&&b>a);
  const ui=s.slice(a,b);
  assert(ui.includes("tuple consistent · source unverified"));assert(ui.includes("held / unverified"));
  assert(ui.includes("Reported citation (not fetched)"));assert(!ui.includes("href=")&&!ui.includes("dangerouslySetInnerHTML"));
});
