// The backend's legacy manual proposal-cycle POST is not idempotent.
// Never feed it to the generic transient retry helper. Retain only a local
// attempt marker (not credentials, conversation content or a server receipt).
const record = value => value !== null && typeof value === "object" && !Array.isArray(value);
const counts = (value, keys) => record(value) && keys.every(key =>
  Number.isSafeInteger(value[key]) && value[key] >= 0);
const confirmed = value => record(value) && value.ok === true &&
  typeof value.run_at === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|\+00:00)$/.test(value.run_at) && Number.isFinite(Date.parse(value.run_at)) &&
  counts(value.generated, ["proposals","reflections","rules","self_notes"]) &&
  counts(value.sensed, ["conversation_turns","market_snapshots","forecast_runs","audit_events"]);

const unknownOutcome = "Proposal-cycle outcome unconfirmed. No automatic retry was made. Have an authorized administrator independently reconcile this attempt against backend audit evidence before any new manual cycle. This interface has no exact request-status receipt.";
const unsafeStorage = "Safe proposal-cycle attempt storage unavailable. No new submission is allowed here.";

export function createManualLearningClient({fetchImpl,storage,now,url}) {
  const key = "qc.manual-proposal-cycle:" + url;
  let busy=false;
  function pending() {
    const value=storage.getItem(key);
    if(value!==null && (typeof value!=="string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value))) {
      throw new Error(unsafeStorage);
    }
    return value;
  }
  function snapshot() {
    try{return {pendingSince:pending(),busy,blocked:false};}
    catch{return {pendingSince:null,busy,blocked:true};}
  }
  async function submit(headers) {
    if(busy)throw new Error("A proposal-cycle request is already in progress.");
    busy=true;
    try {
      let previous;
      try{previous=pending();}catch{throw new Error(unsafeStorage);}
      if(previous!==null)throw new Error(unknownOutcome);
      let started;
      try{
        started=now();
        storage.setItem(key,started);
        if(pending()!==started)throw new Error();
      }catch{throw new Error(unsafeStorage);}
      let response,value;
      try{
        response=await fetchImpl(url,{method:"POST",headers,body:"{}",redirect:"error"});
        value=await response.json();
      }catch{throw new Error(unknownOutcome);}
      // This exact response comes from the existing admin gate before invoking
      // the cycle. It is a rejection, not a successful or ambiguous execution.
      const denied=response.status===403 && record(value) && Object.keys(value).length===1 &&
        ["forbidden","admin access not configured"].includes(value.error);
      if(!response.ok || !confirmed(value)){
        if(denied){
          try{storage.removeItem(key);}catch{throw new Error(unsafeStorage);}
          throw new Error("Proposal-cycle request rejected by the admin gate. No successful cycle is reported. Check authorized credentials before trying again.");
        }
        throw new Error(unknownOutcome);
      }
      try{storage.removeItem(key);}catch{
        // The valid response confirms completion, but the browser still cannot
        // safely accept another operation. snapshot() will expose the hold.
      }
      return value;
    }finally{busy=false;}
  }
  return {snapshot,submit};
}

const clients=new Map();
export function getManualLearningClient(url) {
  if(!clients.has(url)){
    const storage={
      getItem:key=>globalThis.sessionStorage.getItem(key),
      setItem:(key,value)=>globalThis.sessionStorage.setItem(key,value),
      removeItem:key=>globalThis.sessionStorage.removeItem(key),
    };
    clients.set(url,createManualLearningClient({fetchImpl:(...args)=>globalThis.fetch(...args),
      storage,now:()=>new Date().toISOString(),url}));
  }
  return clients.get(url);
}
