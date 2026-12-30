import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {createConversationSession,validateActiveMemoryProjection} from "./conversationSession.mjs";

const at="2001-01-01T00:00:00.000Z";
const config={name:"Fictional QC",persona:"Fixture",welcome_message:"Welcome",capabilities:["Fixture"]};
const answer=(value="A",extra={})=>({reply:"Fictional acknowledgement",memories_added:[{key:"siem",value}],...extra});
const rows=value=>({memories:[{key:"siem",value,confidence:1,source:"fictional",created_at:at}]});
const deferred=()=>{let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b;});return {promise,resolve,reject};};
const tick=()=>new Promise(resolve=>setImmediate(resolve));
let identity=0;
function fixture({credentialConfigured=true,loadConfig=async()=>config,submit=async()=>answer(),loadActive=async()=>rows("A")}={}){
  const calls={config:0,submit:[],active:[]};
  const session=createConversationSession({credentialConfigured,randomUUID:()=>`fictional-${++identity}`,now:()=>at,
    loadConfig:()=>{calls.config++;return loadConfig();},
    submit:p=>{calls.submit.push(p);return submit(p);},
    loadActive:u=>{calls.active.push(u);return loadActive(u);}});
  return {session,calls};
}
const send=(session,value)=>{session.setInput(value);return session.send();};

test("projection strictly validates bounded newest-per-key rows and strips non-display metadata",()=>{
  assert.deepEqual(validateActiveMemoryProjection(rows("A")),[{key:"siem",value:"A"}]);
  assert.deepEqual(validateActiveMemoryProjection({memories:[]}),[]);
  for(const invalid of [null,[],{}, {memories:null},{memories:[{key:"",value:"X"}]},
    {memories:[{key:"siem",value:{}}]},{memories:[{key:"siem",value:"A"},{key:"siem",value:"B"}]},
    {memories:Array.from({length:21},(_,i)=>({key:"k"+i,value:"X"}))}]){
    assert.throws(()=>validateActiveMemoryProjection(invalid),/projection is invalid/);
  }
});

test("no saved credential or confirmed response means no protected memory read",async()=>{
  const missing=fixture({credentialConfigured:false});
  missing.session.open();await tick();await missing.session.refresh();await send(missing.session,"fictional");
  assert.equal(missing.calls.active.length,0);assert.equal(missing.calls.submit.length,0);
  assert.equal(missing.session.getSnapshot().memory.status,"credentials-unavailable");
  assert.match(missing.session.getSnapshot().err,/saved API credential/);
  const configured=fixture();configured.session.open();await tick();await configured.session.refresh();
  assert.equal(configured.calls.active.length,0);
  assert.equal(configured.session.getSnapshot().memory.status,"awaiting-confirmation");
});

test("A→B→A receipt history is not an active projection; each actual returned snapshot replaces it",async()=>{
  let current="";
  const {session,calls}=fixture({
    submit:async p=>{current=p.message;return answer(current);},
    loadActive:async()=>rows(current)
  });
  for(const value of ["Amber","Blue","Amber"]){
    await send(session,value);
    const snap=session.getSnapshot();
    assert.deepEqual(snap.memory,{status:"confirmed",rows:[{key:"siem",value}],observedAt:at});
  }
  assert.equal(calls.submit.length,3);assert.equal(calls.active.length,3);
  assert(calls.active.every(u=>u===session.getSnapshot().userId));
  assert.equal(session.getSnapshot().messages.length,6);
});

test("no new memory acknowledgement still refreshes the authoritative projection, including expiry to empty",async()=>{
  let current=rows("Amber");
  const {session}=fixture({submit:async()=>answer("stale receipt",{memories_added:[]}),loadActive:async()=>current});
  await send(session,"first");assert.equal(session.getSnapshot().memory.rows.length,1);
  current={memories:[]};
  await send(session,"second");assert.deepEqual(session.getSnapshot().memory.rows,[]);
  assert.equal(session.getSnapshot().memory.status,"confirmed");
});

test("GET error clears prior rows; a later valid snapshot can recover without another write",async()=>{
  let active=rows("Amber");
  const {session,calls}=fixture({loadActive:async()=>{if(active instanceof Error)throw active;return active;}});
  await send(session,"first");assert.equal(session.getSnapshot().memory.rows[0].value,"Amber");
  active=new Error("synthetic timeout");
  const failed=session.refresh();assert.deepEqual(session.getSnapshot().memory.rows,[]);assert.equal(session.getSnapshot().memory.status,"checking");
  await failed;assert.deepEqual(session.getSnapshot().memory,{status:"unavailable",rows:[],observedAt:null});
  active=rows("Blue");await session.refresh();assert.equal(session.getSnapshot().memory.rows[0].value,"Blue");
  assert.equal(calls.submit.length,1);
});

test("malformed or duplicated projection is unavailable, never rendered with prior or conflicting rows",async()=>{
  let active=rows("Amber");
  const {session}=fixture({loadActive:async()=>active});
  await send(session,"first");active={memories:[{key:"siem",value:"Amber"},{key:"siem",value:"Blue"}]};
  await session.refresh();assert.deepEqual(session.getSnapshot().memory,{status:"unavailable",rows:[],observedAt:null});
});

test("same-epoch tab detach/remount retains IDs, transcript, mode and input while refreshing authoritative memory",async()=>{
  const {session,calls}=fixture();
  let updates=0;
  const unsubscribe=session.subscribe(()=>updates++);
  session.open();await tick();session.setMode("research");await send(session,"fictional");
  session.setInput("draft");const before=session.getSnapshot();
  unsubscribe();session.suspendView();assert.deepEqual(session.getSnapshot().memory.rows,[]);assert.equal(session.getSnapshot().memory.status,"stale");const afterDetach=updates;session.setInput("same draft");
  assert.equal(updates,afterDetach);
  const sub2=session.subscribe(()=>updates++);
  session.open();await tick();
  const after=session.getSnapshot();
  assert.equal(before.sessionId,after.sessionId);assert.equal(before.userId,after.userId);
  assert.deepEqual(before.messages,after.messages);assert.equal(after.mode,"research");assert.equal(after.input,"same draft");
  assert.equal(calls.config,1);assert.equal(calls.active.length,2);assert.equal(calls.submit.length,1);sub2();
});

test("a hidden tab retains late same-epoch chat reply but defers memory read until it is shown again",async()=>{
  const pending=deferred();const {session,calls}=fixture({submit:async()=>pending.promise});
  const request=send(session,"fictional");session.suspendView();
  pending.resolve(answer());await request;
  assert.equal(calls.active.length,0);
  assert.equal(session.getSnapshot().messages.length,2);
  assert.equal(session.getSnapshot().memory.status,"stale");
  session.open();await tick();
  assert.equal(calls.active.length,1);assert.equal(session.getSnapshot().memory.status,"confirmed");
});

test("credential epoch retirement hides old transcript and memory synchronously; new subject remains distinct",async()=>{
  const pending=deferred();
  const old=fixture({loadActive:async()=>pending.promise});
  const inFlight=send(old.session,"old fictional input");await tick();
  const oldId=old.session.getSnapshot().userId;assert.equal(old.calls.active.length,1);
  old.session.close();assert.deepEqual(old.session.getSnapshot().messages,[]);assert.deepEqual(old.session.getSnapshot().memory.rows,[]);
  assert.equal(old.session.getSnapshot().userId,null);
  const next=fixture({loadActive:async()=>rows("Blue")});await send(next.session,"new fictional");
  assert.notEqual(next.session.getSnapshot().userId,oldId);
  pending.resolve(rows("Amber"));await inFlight;
  assert.deepEqual(old.session.getSnapshot().messages,[]);assert.deepEqual(old.session.getSnapshot().memory.rows,[]);
  assert.equal(next.session.getSnapshot().memory.rows[0].value,"Blue");
  assert.deepEqual(next.calls.active,[next.session.getSnapshot().userId]);
});

for(const operation of ["Save","Clear"]){
  test(operation+" while an old authenticated POST is pending prevents late reply and any old-scope GET",async()=>{
    const pending=deferred();const old=fixture({submit:async()=>pending.promise});
    const request=send(old.session,"old fictional input");const oldId=old.session.getSnapshot().userId;
    old.session.close();
    const next=fixture({credentialConfigured:operation==="Save"});
    pending.resolve(answer("old"));await request;
    assert.equal(old.calls.active.length,0);assert.deepEqual(old.session.getSnapshot().messages,[]);
    assert.equal(old.session.getSnapshot().memory.rows.length,0);assert.notEqual(next.session.getSnapshot().userId,oldId);
    assert.equal(next.calls.submit.length,0);assert.equal(next.calls.active.length,0);
  });
}

test("new message invalidates stale in-flight GET even if it completes after newer authoritative snapshot",async()=>{
  let i=0;const late=deferred();
  const {session}=fixture({loadActive:async()=>++i===1?rows("Amber"):i===2?late.promise:rows("Blue")});
  await send(session,"first");
  const oldRead=session.refresh();
  await send(session,"second");
  assert.equal(session.getSnapshot().memory.rows[0].value,"Blue");
  late.resolve(rows("Amber"));await oldRead;
  assert.equal(session.getSnapshot().memory.rows[0].value,"Blue");
});

test("two concurrent clicks submit once; ambiguous delivery retains the user message, hides memory and does not read",async()=>{
  const pending=deferred();const {session,calls}=fixture({submit:async()=>pending.promise});
  const first=send(session,"first");await send(session,"duplicate");
  assert.equal(calls.submit.length,1);
  pending.reject(new Error("Conversation response not confirmed. No automatic resend was made."));
  await first;assert.equal(calls.active.length,0);assert.equal(calls.submit.length,1);
  assert.equal(session.getSnapshot().memory.status,"unconfirmed");
  assert.match(session.getSnapshot().messages[1].text,/response not confirmed/);
  assert.equal(session.getSnapshot().messages[0].text,"first");
});

test("ambiguous later delivery hides prior snapshot; explicit read may recover current projection but not certify delivery",async()=>{
  let i=0;const {session,calls}=fixture({submit:async()=>{if(++i===2)throw new Error("Conversation response not confirmed.");return answer();}});
  await send(session,"first");assert.equal(session.getSnapshot().memory.status,"confirmed");
  await send(session,"second");assert.equal(session.getSnapshot().memory.status,"unconfirmed");assert.deepEqual(session.getSnapshot().memory.rows,[]);
  assert.equal(calls.active.length,1);
  await session.refresh();assert.equal(session.getSnapshot().memory.status,"confirmed");assert.match(session.getSnapshot().err,/not confirmed/);
  assert.equal(calls.submit.length,2);
});

test("late public configuration cannot overwrite begun transcript or retired epoch",async()=>{
  const late=deferred();const {session}=fixture({loadConfig:async()=>late.promise});
  session.open();await send(session,"first");const before=session.getSnapshot().messages;
  late.resolve(config);await tick();assert.deepEqual(session.getSnapshot().messages,before);
  const retired=deferred();const old=fixture({loadConfig:async()=>retired.promise});old.session.open();old.session.close();
  retired.resolve(config);await tick();assert.deepEqual(old.session.getSnapshot().messages,[]);
  assert.equal(old.session.getSnapshot().config,null);
});

test("actual dashboard wiring inspects source only; retires epoch before credentials change and never projects write receipts",()=>{
  const s=readFileSync(new URL("../QueenCalifia_Unified_Command_Dashboard.jsx",import.meta.url),"utf8");
  const section=(a,b)=>{const i=s.indexOf(a),j=s.indexOf(b,i);assert(i>=0&&j>i);return s.slice(i,j);};
  const consoleView=section("function QCConsoleTab({conversation})","// ─── RESEARCH & QUANT TAB");
  const save=section("const saveAuth = useCallback","const clearAuth");
  const clear=section("const clearAuth = useCallback","useEffect(() => {\n    if (!authConfigured)");
  assert(consoleView.includes("useSyncExternalStore(conversation.subscribe,conversation.getSnapshot"));
  assert(consoleView.includes("memory.status===\"confirmed\"")&&!consoleView.includes("memories_added"));
  assert(s.includes('loadActive:subject=>qcGet("/api/chat/memories?user_id="+encodeURIComponent(subject))'));
  assert(s.includes("<QCConsoleTab conversation={conversation} />"));
  for(const handler of [save,clear]){
    assert(handler.indexOf("conversationRef.current.close()")>=0);
    assert(handler.indexOf("conversationRef.current.close()")<handler.indexOf("saveStoredDashboardAuth("));
    assert(handler.indexOf("saveStoredDashboardAuth(")<handler.indexOf("rotateConversation()"));
  }
  assert(!consoleView.includes("localStorage")&&!consoleView.includes("sessionStorage"));
});
