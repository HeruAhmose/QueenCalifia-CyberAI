import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {createManualLearningClient} from "./manualLearningRequest.mjs";

const url="https://example.invalid/api/identity/learning/cycle/run";
const at="2001-01-01T00:00:00.000Z";
const headers={"X-QC-Admin-Key":"fictional-fixture"};
const valid={ok:true,run_at:at,generated:{proposals:0,reflections:1,rules:0,self_notes:1},sensed:{conversation_turns:0,market_snapshots:0,forecast_runs:0,audit_events:0}};
const response=(status,value)=>({status,ok:status>=200&&status<300,json:async()=>value});
function fixture(fetchImpl,shared=new Map()){
  const storage={getItem:key=>shared.get(key)??null,setItem:(key,value)=>shared.set(key,value),removeItem:key=>shared.delete(key)};
  return {shared,client:createManualLearningClient({fetchImpl,storage,now:()=>at,url})};
}

for(const [label,reply] of [
  ["ambiguous proxy 502",()=>response(502,{error:"proxy"})],
  ["503",()=>response(503,{})],["504",()=>response(504,{})],["408",()=>response(408,{})],
  ["500",()=>response(500,{})],["network",()=>{throw new Error("Failed to fetch");}],
  ["invalid JSON",()=>({status:200,ok:true,json:async()=>{throw new Error("invalid JSON");}})],
  ["false success",()=>response(200,{ok:true})],["invalid run timestamp",()=>response(200,{...valid,run_at:"not a timestamp"})],["wrong counters",()=>response(200,{...valid,generated:{...valid.generated,reflections:"1"}})],
  ["unrecognized denial",()=>response(403,{error:"proxy"})],["negative counter",()=>response(200,{...valid,sensed:{...valid.sensed,audit_events:-1}})],
]){
  test(label+" makes exactly one submission and holds later clicks/remount/reload",async()=>{
    let calls=0;
    const fetchImpl=async(u,init)=>{assert.equal(u,url);assert.equal(init.method,"POST");assert.equal(init.body,"{}");assert.equal(init.redirect,"error");calls++;return reply();};
    const {client,shared}=fixture(fetchImpl);
    await assert.rejects(client.submit(headers),/outcome unconfirmed/);
    assert.equal(client.snapshot().pendingSince,at);
    assert.deepEqual([...shared.values()],[at]);
    await assert.rejects(client.submit(headers),/outcome unconfirmed/);
    await assert.rejects(fixture(fetchImpl,shared).client.submit(headers),/outcome unconfirmed/);
    assert.equal(calls,1);
  });
}

test("confirmed response clears ordinary local marker, distinct deliberate clicks still work",async()=>{
  let calls=0;const {client,shared}=fixture(async()=>{calls++;return response(200,valid);});
  assert.deepEqual(await client.submit(headers),valid);
  assert.equal(shared.size,0);
  assert.equal(client.snapshot().pendingSince,null);
  assert.deepEqual(await client.submit(headers),valid);
  assert.equal(calls,2);
});

test("known actual pre-handler admin denial is not reported as execution",async()=>{
  let calls=0;const {client}=fixture(async()=>++calls===1?response(403,{error:"forbidden"}):response(200,valid));
  await assert.rejects(client.submit(headers),/rejected by the admin gate/);
  assert.equal(client.snapshot().pendingSince,null);
  assert.deepEqual(await client.submit(headers),valid);
  assert.equal(calls,2);
});

test("two synchronous clicks and a separately mounted client cannot duplicate the pending operation",async()=>{
  let resolve,calls=0;const fetchImpl=()=>{calls++;return new Promise(r=>resolve=r);};
  const {client,shared}=fixture(fetchImpl);
  const first=client.submit(headers);
  await assert.rejects(client.submit(headers),/already in progress/);
  await assert.rejects(fixture(fetchImpl,shared).client.submit(headers),/outcome unconfirmed/);
  assert.equal(calls,1);
  resolve(response(200,valid));assert.deepEqual(await first,valid);
});

test("storage read/write/corruption fails closed before a network submission",async()=>{
  let calls=0;const fetchImpl=async()=>{calls++;return response(200,valid);};
  for(const storage of [
    {getItem(){throw Error()},setItem(){},removeItem(){}},
    {getItem(){return null},setItem(){throw Error()},removeItem(){}},
    {getItem(){return "unrecognized"},setItem(){},removeItem(){}},
    {getItem(){return null},setItem(){},removeItem(){}},
  ]){
    const c=createManualLearningClient({fetchImpl,storage,now:()=>at,url});
    await assert.rejects(c.submit(headers),/storage unavailable/);
  }
  assert.equal(calls,0);
});

const main=readFileSync(new URL("../QueenCalifia_Unified_Command_Dashboard.jsx",import.meta.url),"utf8");
const dock=readFileSync(new URL("../panels/LearningDock.jsx",import.meta.url),"utf8");
const section=(source,a,b)=>{const start=source.indexOf(a),end=source.indexOf(b,start);assert(start>=0&&end>start);return source.slice(start,end);};

test("both actual UI handlers use one-shot helper, never generic post or mutating state refresh",async()=>{
  const m=section(main,"  const doLearn = async()=>{","  const createM");
  const d=section(dock,"  async function runCycle() {","  return (");
  let calls=0,queue=0,errors=[],result;
  const {client}=fixture(async()=>{calls++;return response(502,{});});
  const state={manualCycle:client,setBusy:()=>{},setLr:v=>result=v,setCycleMessage:x=>errors.push(x),qcH:()=>headers,adminKey:"fictional-fixture",loadQ:async()=>queue++,setCycleState:()=>{},setErr:x=>errors.push(x),setResult:v=>result=v,hdrs:()=>headers};
  const run=(source,fn)=>new Function("s",`const {manualCycle,setBusy,setLr,setCycleMessage,qcH,adminKey,loadQ,setCycleState,setErr,setResult,hdrs}=s; ${source} return ${fn}();`)(state);
  assert(!m.includes("qcPost")&&!d.includes("apiPost")&&!m.includes("loadPs"));
  await run(m,"doLearn");await run(d,"runCycle");assert.equal(calls,1);assert.equal(queue,0);assert.equal(result,null);
  assert(errors.some(x=>x.includes("outcome unconfirmed")));
  const ok=fixture(async()=>{calls++;return response(200,valid);});
  state.manualCycle=ok.client;
  await run(m,"doLearn");assert.deepEqual(result,valid);assert.equal(queue,1);
  await run(d,"runCycle");assert.deepEqual(result,valid);assert.equal(calls,3);
});

test("ordinary dashboard GET still retries transient proxy errors",async()=>{
  const retry=section(main,"const _qcNetworkish","const qcGet");
  const get=section(main,"const qcGet =","const qcPost");
  let calls=0;
  const run=new Function("fetch","_qcSleep","QC_FETCH_RETRIES","QC_FETCH_RETRY_BASE_MS","QC_API","qcH","qcRequestError",`${retry}\n${get}\nreturn qcGet("/read-only-fixture");`);
  const value=await run(async(_u,init)=>{assert.equal(init.method,undefined);return ++calls===1?response(502,{}):response(200,{fixture:true});},async()=>{},4,0,"https://example.invalid",()=>({}),x=>x);
  assert.deepEqual(value,{fixture:true});assert.equal(calls,2);
});
