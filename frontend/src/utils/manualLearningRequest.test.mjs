import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {createManualLearningClient,getManualLearningClient} from "./manualLearningRequest.mjs";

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

test("both UI entry points share the imported one-shot registry rather than dynamically executing source",async t=>{
  const m=section(main,"  const doLearn = async()=>{","  const createM");
  const d=section(dock,"  async function runCycle() {","  return (");
  // Source is inspected as data only. The actual Chrome experience fixture
  // separately clicks the mounted dashboard and exercises the underlying GET.
  assert(main.includes('getManualLearningClient(`${QC_API}/api/identity/learning/cycle/run`)'));
  assert(dock.includes('getManualLearningClient(`${API}/api/identity/learning/cycle/run`)'));
  assert(m.includes("manualCycle.submit(qcH(adminKey))")&&d.includes("manualCycle.submit(hdrs(adminKey))"));
  assert(m.includes("await loadQ()")&&!m.includes("loadPs")&&!m.includes("qcPost")&&!d.includes("apiPost"));
  assert(m.includes("setLr(null)")&&d.includes("setResult(null)"));
  assert(m.includes("setCycleMessage(e.message)")&&d.includes("setErr(e.message)"));
  assert(main.includes("disabled={busy||cycleState.blocked||!!cycleState.pendingSince}"));
  assert(dock.includes("disabled={busy || !adminKey || cycleState.blocked || !!cycleState.pendingSince}"));

  const descriptors=new Map(["fetch","sessionStorage"].map(key=>[key,Object.getOwnPropertyDescriptor(globalThis,key)]));
  t.after(()=>{
    for(const [key,desc] of descriptors)if(desc)Object.defineProperty(globalThis,key,desc);else delete globalThis[key];
  });
  const shared=new Map();
  Object.defineProperty(globalThis,"sessionStorage",{configurable:true,value:{
    getItem:key=>shared.get(key)??null,setItem:(key,value)=>shared.set(key,value),removeItem:key=>shared.delete(key)
  }});
  let calls=0,finish;
  Object.defineProperty(globalThis,"fetch",{configurable:true,value:(u,init)=>{
    assert.equal(init.method,"POST");assert.equal(init.body,"{}");assert.equal(init.redirect,"error");
    calls++;
    if(u===url)return new Promise(resolve=>{finish=resolve;});
    assert.equal(u,"https://confirmed.example.invalid/api/identity/learning/cycle/run");
    return Promise.resolve(response(200,valid));
  }});
  const dashboardClient=getManualLearningClient(url),alternateClient=getManualLearningClient(url);
  assert.strictEqual(dashboardClient,alternateClient);
  const first=dashboardClient.submit(headers);
  await assert.rejects(alternateClient.submit(headers),/already in progress/);
  finish(response(502,{}));
  await assert.rejects(first,/outcome unconfirmed/);
  await assert.rejects(alternateClient.submit(headers),/outcome unconfirmed/);
  assert.equal(calls,1);
  assert.match(dashboardClient.snapshot().pendingSince,/Z$/);
  assert.equal(shared.size,1);
  assert(!JSON.stringify([...shared]).includes("fictional-fixture"));

  const confirmedURL="https://confirmed.example.invalid/api/identity/learning/cycle/run";
  const confirmedDashboard=getManualLearningClient(confirmedURL),confirmedAlternate=getManualLearningClient(confirmedURL);
  assert.strictEqual(confirmedDashboard,confirmedAlternate);
  assert.deepEqual(await confirmedDashboard.submit(headers),valid);
  assert.deepEqual(await confirmedAlternate.submit(headers),valid);
  assert.equal(calls,3);
  assert.equal(confirmedDashboard.snapshot().pendingSince,null);
});

test("ordinary dashboard GET still delegates to transient retry; real Chrome certifies 502-to-success",()=>{
  const retry=section(main,"const _qcNetworkish","const qcGet");
  const get=section(main,"const qcGet =","const qcPost");
  assert(get.includes('qcFetchWithRetry(`${QC_API}${p}`, { headers: qcH(ak, apiKey) })'));
  assert(!get.includes('method: "POST"'));
  assert(retry.includes("status === 502 || status === 503 || status === 504"));
  assert(retry.includes("await fetch(url, init)"));
  assert(retry.includes("_qcStatusRetry(r.status) && attempt < QC_FETCH_RETRIES - 1"));
  assert(retry.includes("await _qcSleep(QC_FETCH_RETRY_BASE_MS * (attempt + 1))"));
  assert(retry.includes("_qcNetworkish(e)"));
});
