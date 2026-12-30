// Browser-side consistency checks for the existing strict, reviewed relation
// receipt. This is not a signature, source review, semantic entailment check,
// proof engine, or authority to fetch an external citation.
const record=value=>value!==null&&typeof value==="object"&&!Array.isArray(value);
const has=(o,k)=>Object.prototype.hasOwnProperty.call(o,k);
const exactKeys=(o,keys)=>record(o)&&Object.keys(o).length===keys.length&&keys.every(k=>has(o,k));
const sha=value=>typeof value==="string"&&/^[a-f0-9]{64}$/.test(value);
const id=value=>typeof value==="string"&&/^[A-Za-z0-9_.:-]{1,80}$/.test(value);
const reviewId=value=>typeof value==="string"&&/^[a-f0-9]{32}$/.test(value);
const relationSet=new Set(["located_in","part_of","kind_of","authored_by","published_in","year","unit","equivalent_to"]);
const small=value=>typeof value==="string"&&value.length>0&&[...value].length<=120&&!!value.trim()&&/^[\p{L}\p{N}_ .,'()\-]+$/u.test(value);
const held=reason=>({status:"held",reason});
const notReturned=()=>({status:"not-returned",reason:"No bounded proof receipt was returned; this reply is not independently verified here."});
const invalid=()=>held("Receipt held: a required field, explicit request/reply binding, exact tuple hash, provenance link, or freshness check did not match.");
const sourceKeys=["record_id","source_id","source_url","source_sha256","evidence_start","evidence_end","reviewed_at","expires_at","bundle_sha256","fact_sha256","review_id","review_digest"];

function explicitPath(message,mode){
  if(!["research","lab"].includes(mode)||typeof message!=="string"||message.length>8192||/[\r\n]/.test(message))return null;
  let text=message.trim();
  const greeting=text.match(/^(?:hello|hi|hey|good morning|good evening)(?:\s+(?:qc|queen califia|there))?\s*[,!:.]\s*(\S.*)$/i);
  if(greeting)text=greeting[1].replace(/^please\s+/i,"").trim();
  const match=text.match(/^evidence(?: path)?\s*:\s*(.*)$/i);
  if(!match)return null;
  const parts=match[1].split("|").map(x=>x.trim()),subject=parts.shift();
  const relations=parts.map(x=>x.toLowerCase().split(/\s+/).join("_"));
  if(!small(subject)||relations.length<1||relations.length>3||!relations.every(r=>relationSet.has(r)))return null;
  return {subject,relations};
}

function utc(value){
  if(typeof value!=="string"||value.length>40)return NaN;
  const m=value.match(/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,6})?(?:Z|\+00:00)$/);
  if(!m)return NaN;
  const d=new Date(value);
  if(!Number.isFinite(d.getTime())||d.getUTCFullYear()!==Number(m[1])||
    d.getUTCMonth()+1!==Number(m[2])||d.getUTCDate()!==Number(m[3])||
    d.getUTCHours()!==Number(m[4])||d.getUTCMinutes()!==Number(m[5])||d.getUTCSeconds()!==Number(m[6]))return NaN;
  return d.getTime();
}

function publicCitation(value){
  if(typeof value!=="string"||value.length>512||!value.startsWith("https://")||/[\s\\\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/u.test(value))return false;
  try{
    const u=new URL(value);
    return u.protocol==="https:"&&!!u.hostname&&!u.username&&!u.password&&!u.search&&!u.hash;
  }catch{return false;}
}

function graphTrace(trace){
  if(!Array.isArray(trace)||trace.length!==9)return false;
  const expected=[["input_router","matched"],["scope_guard","passed"],["provenance","passed"],
    ["entity_grounding","passed"],["evidence_retrieval","passed"],["conflict_review","passed"],
    ["relation_deduction","passed"],["independent_verification","passed"],["answer_synthesis","rendered"]];
  return trace.every((item,i)=>exactKeys(item,i===2?["specialist","status","eligible_records"]:["specialist","status"])&&
    item.specialist===expected[i][0]&&item.status===expected[i][1]&&
    (i!==2||(Number.isInteger(item.eligible_records)&&item.eligible_records>=1&&item.eligible_records<=128)));
}

export async function assessProofReceipt(response,{message,mode,now=Date.now()}={}){
  // A missing receipt on ordinary dialogue is not a proof failure, but cannot
  // become a verified result. Any proof-related claim must be checked or held.
  if(!record(response))return invalid();
  if(has(response,"conditional_proof")||has(response,"semantic_interpretation_qualified")||
    has(response,"answer_verified")||response.status==="conditional_path_verified")
    return held("Conditional semantic interpretation is not a verified answer; held/unverified here.");
  const claimed=["proof_verified","proof","specialist_status","reasoning_trace"].some(k=>has(response,k))||
    (typeof response.engine==="string"&&response.engine.startsWith("local:specialists:"));
  if(!claimed)return notReturned();
  if(response.proof_verified===false&&response.specialist_status==="held"&&response.engine==="local:specialists:held"&&!has(response,"proof"))
    return held("Backend held the bounded proof. No independently verified receipt is available here.");
  if(response.proof_verified!==true||response.specialist_status!=="verified"||!record(response.proof))return invalid();
  if(response.proof.kind!=="reviewed_relation_path")
    return held("Backend reports a bounded proof; this receipt type is not independently checked by the console. Held/unverified here.");
  if(response.engine!=="local:specialists:evidence"||!graphTrace(response.reasoning_trace)||
    !exactKeys(response.proof,["kind","links"])||!Array.isArray(response.proof.links))return invalid();
  const request=explicitPath(message,mode),links=response.proof.links,clock=typeof now==="number"?now:utc(now);
  if(!request||!Number.isFinite(clock)||links.length!==request.relations.length)return invalid();
  const hash=bytes=>globalThis.crypto.subtle.digest("SHA-256",bytes);
  const hex=bytes=>Array.from(new Uint8Array(bytes),x=>x.toString(16).padStart(2,"0")).join("");
  const clean=[],recordSeen=new Map(),reviewSeen=new Map(),sources=new Set();
  let previous=request.subject,bundle=null,earliestExpiry=Infinity;
  try{
    for(let i=0;i<links.length;i++){
      const link=links[i];
      if(!exactKeys(link,["subject","relation","object","records"])||link.subject!==previous||
        link.relation!==request.relations[i]||!small(link.object)||!Array.isArray(link.records)||
        link.records.length<1||link.records.length>128)return invalid();
      const perLink=new Set(),records=[];
      for(const item of link.records){
        if(!exactKeys(item,["record_id","source_id","sha256","reviewed_source"])||!id(item.record_id)||
          !id(item.source_id)||!sha(item.sha256)||perLink.has(item.record_id))return invalid();
        perLink.add(item.record_id);
        const p=item.reviewed_source;
        if(!exactKeys(p,sourceKeys)||p.record_id!==item.record_id||p.source_id!==item.source_id||
          p.fact_sha256!==item.sha256||!sha(p.source_sha256)||!sha(p.bundle_sha256)||!sha(p.review_digest)||
          !reviewId(p.review_id)||!publicCitation(p.source_url)||!Number.isInteger(p.evidence_start)||
          !Number.isInteger(p.evidence_end)||p.evidence_start<0||p.evidence_end<=p.evidence_start||
          p.evidence_end>16384||!Number.isFinite(utc(p.reviewed_at))||!Number.isFinite(utc(p.expires_at))||
          !(utc(p.reviewed_at)<=clock&&clock<utc(p.expires_at)))return invalid();
        if(bundle!==null&&bundle!==p.bundle_sha256)return invalid();
        bundle=p.bundle_sha256;
        earliestExpiry=Math.min(earliestExpiry,utc(p.expires_at));
        // Only recompute from the presented exact raw tuple. If source spelling
        // differs after server normalization, hold rather than invent aliases.
        const bytes=new TextEncoder().encode(JSON.stringify([item.record_id,item.source_id,link.subject,link.relation,link.object]));
        if(hex(await hash(bytes))!==item.sha256)return invalid();
        const shown=Object.fromEntries(sourceKeys.map(key=>[key,p[key]]));
        const signature=JSON.stringify(shown);
        if(recordSeen.has(item.record_id)&&recordSeen.get(item.record_id)!==signature)return invalid();
        if(reviewSeen.has(p.review_id)&&reviewSeen.get(p.review_id)!==item.record_id)return invalid();
        recordSeen.set(item.record_id,signature);reviewSeen.set(p.review_id,item.record_id);sources.add(item.source_id);
        records.push(shown);
      }
      clean.push({subject:link.subject,relation:link.relation,object:link.object,records});
      previous=link.object;
    }
    if(recordSeen.size>response.reasoning_trace[2].eligible_records||
      response.reply!==`Reviewed evidence supports: ${previous}. Sources: ${[...sources].sort().join(", ")}.`)return invalid();
  }catch{return held("Receipt held: the console could not complete its bounded consistency check.");}
  return {status:"consistent",reason:"Backend reports a reviewed relation path; exact presented tuple hashes and request/reply links are internally consistent. Source snapshot, approval authority, and semantic meaning are held/unverified independently here; the response is not cryptographically authenticated.",links:clean,checkedAt:new Date(clock).toISOString(),expiresAt:earliestExpiry};
}

// Stored transcript receipts are historical. Once any reported source review
// expires, no longer present an internally consistent current receipt.
export function presentProofReceipt(receipt,now=Date.now()){
  if(!receipt||receipt.status!=="consistent")return receipt;
  if(!Number.isFinite(now)||!Number.isFinite(receipt.expiresAt)||now>=receipt.expiresAt)
    return held("Receipt held: a reported source review is no longer current. Original reply is preserved; no independent verification is claimed.");
  return receipt;
}
