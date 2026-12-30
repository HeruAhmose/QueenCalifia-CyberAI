import React, { useId, useState } from "react";
import "./SovereignCognitiveJourney.css";

const SOURCE = "https://github.com/HeruAhmose/QueenCalifia-CyberAI/blob/4314fd90a517f33561ea939f2841100df15c68fa/";
const roles = [
  ["01","input_router","Input routing","Interpret only bounded, supported requests.","perception"],
  ["02","scope_guard","Scope guard","Constrain read-only operations before computation.","perception"],
  ["03","arithmetic","Exact arithmetic","Compute rational results in exact precision.","deduction"],
  ["04","provenance","Provenance","Validate reviewed records, integrity and scope.","deduction"],
  ["05","entity_grounding","Identity grounding","Match the subject without inventing aliases.","deduction"],
  ["06","evidence_retrieval","Evidence retrieval","Find reviewed relationship records.","deduction"],
  ["07","conflict_review","Conflict review","Hold ambiguous or contradictory evidence.","deduction"],
  ["08","relation_deduction","Relational deduction","Resolve one to three explicit evidence links.","deduction"],
  ["09","answer_synthesis","Answer synthesis","Render bounded results and source bindings.","verification"],
  ["10","independent_verification","Independent verification","Recompute arithmetic and validate proof paths.","verification"],
  ["11","open_domain_reasoning","Open-domain reasoning","General-language model qualification remains open.","held"],
  ["12","learning_promotion","Learning promotion","No automatic promotion of unqualified weights.","held"],
];
const movements = [
  {id:"perception",number:"I",title:"The threshold",subtitle:"Interpret before acting",body:"A request enters through a constrained grammar. The scope guard refuses unsupported work; the request never acquires authority merely because it was understood.",test:"test_unrelated_prompts_are_not_hijacked",line:30},
  {id:"deduction",number:"II",title:"The evidence chamber",subtitle:"Deduce from what is present",body:"Exact arithmetic and reviewed evidence take separate pathways. Subject identity, provenance and conflicts are checked before a bounded relationship can support a conclusion.",test:"test_conflicting_or_missing_relationship_held",line:109},
  {id:"verification",number:"III",title:"The second witness",subtitle:"Prove before rendering",body:"Independent arithmetic and proof checks validate the result. A disagreement is held rather than converted into a confident answer. This is the discipline behind the rendered response.",test:"test_verification_disagreement_holds_result",line:71},
  {id:"held",number:"IV",title:"The unfinished horizon",subtitle:"Qualification is not assumed",body:"Two registry entries are deliberately unavailable. General-language reasoning and learned-weight promotion must earn independent evidence before deployment. The exhibition makes that boundary visible.",test:"test_registry_exposes_only_callable_available_roles",line:22},
];
function CircuitMap({selected}) {
  const uid=useId().replace(/[^a-zA-Z0-9_-]/g,"");
  const points=roles.map((r,i)=>{
    const theta=(i*30-90)*Math.PI/180;
    return [340+245*Math.cos(theta),240+180*Math.sin(theta)];
  });
  return <svg className="qc-cognitive-circuit" viewBox="0 0 680 480" aria-hidden="true" focusable="false">
    <defs>
      <radialGradient id={uid+"core"}><stop stopColor="#213342"/><stop offset="1" stopColor="#071019"/></radialGradient>
      <linearGradient id={uid+"gold"}><stop stopColor="#ffe4a4"/><stop offset="1" stopColor="#8c692f"/></linearGradient>
      <pattern id={uid+"grid"} width="30" height="30" patternUnits="userSpaceOnUse"><path d="M30 0H0V30" fill="none" stroke="#b9b5a2" strokeOpacity=".07"/></pattern>
    </defs>
    <rect width="680" height="480" fill="#070d14"/><rect width="680" height="480" fill={"url(#"+uid+"grid)"}/>
    <ellipse cx="340" cy="240" rx="245" ry="180" fill="none" stroke="#b09258" strokeOpacity=".48"/>
    <ellipse cx="340" cy="240" rx="213" ry="151" fill="none" stroke="#5db6bf" strokeOpacity=".24" strokeDasharray="3 8"/>
    {points.map(([x,y],i)=><path key={"ray"+i} d={"M"+x+" "+y+" L340 240"} stroke={roles[i][4]===selected?"#d4af68":"#3d535d"} strokeOpacity={roles[i][4]===selected?".68":".32"} strokeWidth={roles[i][4]===selected?2:1} fill="none" strokeDasharray={i>=10?"5 8":undefined}/>)}
    <path d="M340 99 462 169 462 311 340 381 218 311 218 169Z" fill={"url(#"+uid+"core)"} stroke={"url(#"+uid+"gold)"} strokeWidth="2"/>
    <path d="M340 148 419 194 419 286 340 332 261 286 261 194Z" fill="none" stroke="#77ced5" strokeWidth="1.5" strokeOpacity=".63"/>
    <path d="M340 188 392 240 340 292 288 240Z" fill="#0b1820" stroke="#d2ab65" strokeWidth="2"/>
    <path d="M340 210 370 240 340 270 310 240Z" fill="#7ac6c8" fillOpacity=".13" stroke="#8ce0de"/>
    <text x="340" y="238" textAnchor="middle" fontFamily="Georgia,serif" fontSize="25" fill="#f5e2ba">QC</text>
    <text x="340" y="303" textAnchor="middle" fontFamily="system-ui,sans-serif" fontSize="11" letterSpacing="2" fill="#9bd8d8">PROOF BOUNDARY</text>
    {points.map(([x,y],i)=>{
      const active=roles[i][4]===selected, held=i>=10;
      return <g key={roles[i][1]} opacity={active?1:.62}>
        <circle cx={x} cy={y} r={active?29:25} fill="#0a141c" stroke={held?"#d5a09b":active?"#f2cf86":"#8bbbc0"} strokeWidth={active?2.3:1.2} strokeDasharray={held?"4 4":undefined}/>
        <circle cx={x} cy={y} r="19" fill={active&&!held?"#193039":"none"} stroke="#5f706f" strokeOpacity=".45"/>
        <text x={x} y={y+5} textAnchor="middle" fontSize="14" fontWeight="600" fontFamily="system-ui,sans-serif" fill={held?"#f2c2bd":"#ebd8ad"}>{roles[i][0]}</text>
      </g>;
    })}
    <g fill="#b5c5ca" fontFamily="system-ui,sans-serif" fontSize="11" letterSpacing="1.4">
      <text x="20" y="26">SOVEREIGN CIRCUITRY / ROLE REGISTRY</text>
      <text x="20" y="458">SOLID: BOUNDED · DASHED: UNQUALIFIED</text>
    </g>
    <path d="M13 44V13H44M636 13H667V44M13 436V467H44M636 467H667V436" fill="none" stroke="#be9c61" strokeOpacity=".55"/>
  </svg>
}
export default function SovereignCognitiveJourney({onGoToGovernance}) {
  const [index,setIndex]=useState(0);
  const movement=movements[index];
  const title=useId(),detail=useId();
  return <section className="qc-cognitive-journey" aria-labelledby={title} data-qc-cognitive-journey>
    <div className="qc-cognitive-intro">
      <p className="qc-cognitive-kicker">QUEEN CALIFIA CYBERAI / THE SOVEREIGN INTELLIGENCE</p>
      <h3 id={title}>Twelve channels.<br/><em>One standard of proof.</em></h3>
      <p>Queen Califia’s own cognitive architecture is an engineering design, not a claim of biological consciousness. Her registered specialists separate interpretation, deduction and verification.</p>
      <p className="qc-cognitive-fact"><strong>10</strong> bounded callable roles <span>·</span> <strong>2</strong> unqualified roles</p>
      <button type="button" className="qc-cognitive-governance-jump" onClick={onGoToGovernance}>Go to governance controls <span aria-hidden="true">↓</span></button>
    </div>
    <div className="qc-cognitive-stage">
      <figure>
        <CircuitMap selected={movement.id}/>
        <figcaption>Original resolution-independent schematic. Editorial role grouping; not a claim of physical neural wiring, native photographic capture, or live telemetry.</figcaption>
      </figure>
      <div className="qc-cognitive-narrative">
        <div className="qc-cognitive-selector" role="group" aria-label="Cognitive story movements">
          {movements.map((entry,i)=><button key={entry.id} type="button" aria-pressed={index===i} aria-controls={detail} onClick={()=>setIndex(i)}><span>{entry.number}</span>{entry.title}</button>)}
        </div>
        <div className="qc-cognitive-detail" id={detail} aria-live="polite" aria-atomic="true">
          <div className="qc-cognitive-movement-number">{movement.number} / {movement.id==="held"?"BOUNDARY":"MOVEMENT"}</div>
          <h4>{movement.subtitle}</h4><p>{movement.body}</p>
          <ol className="qc-cognitive-role-list">
            {roles.filter(r=>r[4]===movement.id).map(r=><li key={r[1]} data-qc-cognitive-role={r[1]}><span>{r[0]}</span><div><strong>{r[2]}</strong><small>{r[3]}</small></div></li>)}
          </ol>
          <a href={SOURCE+"tests/test_specialists_runtime.py#L"+movement.line} target="_blank" rel="noopener noreferrer">View exact source test <span aria-hidden="true">↗</span><span className="sr-only"> (opens in new tab)</span></a>
        </div>
      </div>
    </div>
    <div className="qc-cognitive-end"><span>Source revision 4314fd90a517 · Repository capabilities; no operational certification.</span><a href={SOURCE+"backend/modules/conversation/specialists.py"} target="_blank" rel="noopener noreferrer">Inspect the complete role registry ↗<span className="sr-only"> (opens in new tab)</span></a></div>
  </section>
}
