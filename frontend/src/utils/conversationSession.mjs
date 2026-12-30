import {validateConversationConfig,validateConversationReply} from "./conversationResponse.mjs";
import {assessProofReceipt} from "./proofReceipt.mjs";

const record = value => value!==null && typeof value==="object" && !Array.isArray(value);
const nonblank = value => typeof value==="string" && value.trim().length>0;

export function validateActiveMemoryProjection(value) {
  if(!record(value)||!Array.isArray(value.memories)||value.memories.length>20)
    throw new Error("Active memory projection is invalid.");
  const keys=new Set();
  return value.memories.map(row=>{
    if(!record(row)||!nonblank(row.key)||typeof row.value!=="string"||keys.has(row.key))
      throw new Error("Active memory projection is invalid.");
    keys.add(row.key);
    // Only the current read projection is displayed, not historical receipts.
    return {key:row.key,value:row.value};
  });
}

const memoryView=(status,rows=[],observedAt=null)=>({status,rows,observedAt});

// An in-memory UI scope, not an authenticated principal. The caller must
// retire it synchronously whenever the saved dashboard credential changes.
// No credentials, IDs, transcript, or memory are persisted in web storage.
export function createConversationSession({credentialConfigured,randomUUID,loadConfig,loadActive,submit,now=()=>new Date().toISOString()}) {
  let sessionId=null,userId=null;
  try {
    const a=randomUUID(),b=randomUUID();
    if(nonblank(a)&&nonblank(b)&&a!==b){sessionId="ses-"+a;userId="usr-"+b;}
  }catch{}
  const listeners=new Set();
  let closed=false, visible=true, configStarted=false, readGeneration=0, nextId=0, confirmedAuth=false;
  let state={sessionId,userId,credentialConfigured:credentialConfigured===true,confirmedConversation:false,closed:false,mode:"cyber",
    messages:[],input:"",busy:false,err:"",config:null,configPending:true,configError:"",
    memory:memoryView(credentialConfigured?"awaiting-confirmation":"credentials-unavailable")};
  const publish=patch=>{
    if(closed)return;
    state={...state,...patch};
    for(const listener of listeners)listener();
  };
  const subscribe=listener=>{listeners.add(listener);return ()=>listeners.delete(listener);};
  const getSnapshot=()=>state;
  const id=prefix=>prefix+"-"+(++nextId);
  const holdMemory=()=>memoryView("unconfirmed");
  const refresh=async()=>{
    if(closed||!visible||state.busy)return;
    const generation=++readGeneration;
    if(!state.credentialConfigured||!state.userId||!confirmedAuth){
      publish({memory:memoryView(state.credentialConfigured?"awaiting-confirmation":"credentials-unavailable")});
      return;
    }
    publish({memory:memoryView("checking")});
    try{
      const rows=validateActiveMemoryProjection(await loadActive(state.userId));
      if(closed||!visible||generation!==readGeneration||state.busy)return;
      publish({memory:memoryView("confirmed",rows,now())});
    }catch{
      if(closed||!visible||generation!==readGeneration||state.busy)return;
      // Never continue displaying an earlier snapshot as if it were current.
      publish({memory:memoryView("unavailable")});
    }
  };
  const open=()=>{
    if(closed)return;
    visible=true;
    if(!configStarted){
      configStarted=true;
      void(async()=>{
        try{
          const config=validateConversationConfig(await loadConfig());
          if(closed)return;
          const welcome=config.welcome_message.trim();
          publish({config,messages:welcome&&!state.messages.length?
            [{id:id("w"),role:"assistant",text:welcome}]:state.messages});
        }catch{
          publish({configError:"Configuration unavailable. Live capability is not verified; connect and check the backend before relying on this console."});
        }finally{publish({configPending:false});}
      })();
    }
    // A returned tab must not present a previous projection as current.
    // Do not issue a new read during a submitted but unconfirmed message.
    if(!state.busy&&confirmedAuth)void refresh();
  };
  const suspendView=()=>{
    if(closed)return;
    visible=false;++readGeneration;
    if(confirmedAuth&&!state.busy)publish({memory:memoryView("stale")});
  };
  const setMode=mode=>{if(["cyber","research","lab"].includes(mode))publish({mode});};
  const setInput=input=>{if(typeof input==="string")publish({input});};
  const send=async()=>{
    if(closed||state.busy||!state.input.trim())return;
    if(!state.credentialConfigured||!state.sessionId||!state.userId){
      publish({err:"A saved API credential and a secure browser session are required to send a message."});
      return;
    }
    const message=state.input.trim(),payload={message,session_id:state.sessionId,user_id:state.userId,mode:state.mode};
    // Both the synchronous busy lock and generation increment precede I/O.
    // No older projection can publish while a new write may change it.
    ++readGeneration;
    publish({err:"",busy:true,input:"",memory:holdMemory(),
      messages:[...state.messages,{id:id("u"),role:"user",text:message}]});
    try{
      const d=validateConversationReply(await submit(payload));
      if(closed)return;
      const proofReceipt=await assessProofReceipt(d,{message:payload.message,mode:payload.mode,now:now()});
      if(closed)return;
      confirmedAuth=true;
      publish({confirmedConversation:true,messages:[...state.messages,{id:id("a"),role:"assistant",text:d.reply,
        engine:typeof d.engine==="string"&&d.engine.length<=160?d.engine:null,
        inference:d.inference&&typeof d.inference==="object"?d.inference:null,proofReceipt}],busy:false});
      // A write acknowledgement is never treated as a current memory read.
      if(visible)await refresh();
      else publish({memory:memoryView("stale")});
    }catch(e){
      if(closed)return;
      const msg=typeof e?.message==="string"?e.message:"Conversation response not confirmed.";
      publish({err:msg,busy:false,memory:holdMemory(),
        messages:[...state.messages,{id:id("e"),role:"assistant",text:"Error: "+msg}]});
    }
  };
  const close=()=>{
    if(closed)return;
    closed=true;visible=false;++readGeneration;
    state={...state,closed:true,sessionId:null,userId:null,credentialConfigured:false,confirmedConversation:false,messages:[],input:"",
      memory:memoryView("credentials-unavailable"),busy:false,err:"",config:null,configPending:false,configError:""};
    for(const listener of listeners)listener();
    listeners.clear();
  };
  return {subscribe,getSnapshot,open,suspendView,refresh,setMode,setInput,send,close};
}
