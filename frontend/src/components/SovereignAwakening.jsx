import React, { useCallback, useEffect, useRef, useState } from "react";
import { useReducedMotion } from "framer-motion";
import { useSound } from "../contexts/SoundContext.jsx";
import SovereignTwelve, { SovereignHall } from "./SovereignTwelve.jsx";
import "./SovereignCinema.css";

const assets = import.meta.env.BASE_URL + "qc-assets/";
const portraits = { sealed:"idle", linking:"active", authorized:"staff_raised", entering:"ascended" };
const labels = { sealed:"I / The sentinel", linking:"II / The rehearsal", authorized:"III / The threshold", entering:"IV / The command field" };

export default function SovereignAwakening({ onComplete, onAwaken }) {
  const reduce = !!useReducedMotion();
  const [phase,setPhase] = useState("sealed");
  const [still,setStill] = useState(false);
  const [visible,setVisible] = useState(() => !document.hidden);
  const timers = useRef([]);
  const {toggle,enabled,play} = useSound();
  useEffect(() => () => timers.current.forEach(clearTimeout), []);
  useEffect(() => {
    const synchronize = () => setVisible(!document.hidden);
    document.addEventListener("visibilitychange",synchronize);
    return () => document.removeEventListener("visibilitychange",synchronize);
  },[]);
  useEffect(() => {
    if (reduce) { onAwaken?.(); onComplete?.(); }
  },[reduce,onAwaken,onComplete]);
  const awaken = useCallback(() => {
    if (phase === "sealed") {
      play("sovereign_awaken"); onAwaken?.(); setPhase("linking");
      timers.current.push(setTimeout(() => setPhase("authorized"),1700));
    } else if (phase === "authorized") {
      play("button_click"); setPhase("entering");
      timers.current.push(setTimeout(onComplete,still?0:300));
    }
  },[phase,play,onAwaken,onComplete,still]);
  if (reduce) return null;
  const avatarState = portraits[phase];
  const image = assets + avatarState + "_avatar_";
  return (
    <main className="qc-sovereign-awakening qc-cinema" data-qc-awakening-phase={phase}
      data-qc-awakening-avatar-state={avatarState} data-qc-render-mode={still?"still":"cinema"} data-qc-visible={visible?"true":"false"}>
      <SovereignHall className="qc-cinema-hall" />
      <header className="qc-cinema-masthead">
        <div><img src={assets+"branding/sigil/sigil_icon_64.png"} width="36" height="36" alt="" />
          <span>QUEEN CALIFIA <small>SOVEREIGN COGNITIVE DEFENSE</small></span></div>
        <p>HERUAHMOSE STUDIOS <span> / THE LIVING BLUEPRINT</span></p>
      </header>
      <div className="qc-cinema-stage">
        <section className="qc-cinema-copy">
          <p className="qc-cinema-kicker">THE ARCHITECTURE OF TRUST <span> / 001</span></p>
          <h1>Queen <span className="qc-cinema-break"/>Califia<span className="qc-cinema-period">.</span></h1>
          <p className="qc-cinema-thesis">Power without permission<br/>is not sovereignty.</p>
          <p className="qc-cinema-description">Sovereign cybersecurity intelligence. Research orchestration. Defensible human-in-the-loop decisions.</p>
          <div className="qc-cinema-actions">
            <button className="qc-cinema-primary" type="button" onClick={awaken} disabled={phase==="linking"||phase==="entering"}>
              {phase==="sealed"?"AWAKEN SOVEREIGN INTELLIGENCE":phase==="linking"?"LINKING INTELLIGENCE LATTICE…":"ENTER COMMAND FIELD"} <span aria-hidden="true">↗</span>
            </button>
            <SovereignTwelve />
          </div>
          <div className="qc-cinema-controls">
            <button type="button" onClick={toggle} aria-pressed={enabled} data-qc-sound={enabled?"on":"off"}>{enabled?"Sound on":"Sound off"}</button>
            <button type="button" onClick={()=>setStill(v=>!v)} aria-pressed={still} data-qc-still>{still?"Still frame":"Cinematic motion"}</button>
          </div>
          <p className="qc-cinema-disclosure" data-qc-hall-provenance>AI-generated concept architecture. Ceremonial entry only; not live telemetry or operational authorization.</p>
        </section>
        <figure className="qc-cinema-portrait" data-qc-sovereign-portrait="active-awakening">
          <div className="qc-cinema-portrait-frame">
            <picture key={avatarState}>
              <source media="(max-width:760px)" srcSet={image+"md.png"} />
              <img src={image+"lg.png"} width="800" height="800" alt={"Queen Califia — "+avatarState} decoding="async" fetchPriority="high" />
            </picture>
            <span className="qc-awaken-holo-scan" aria-hidden="true" />
          </div>
          <figcaption><span aria-live="polite">{labels[phase]}</span><span>CHARACTER ART / CEREMONIAL STATE</span></figcaption>
        </figure>
      </div>
      <footer className="qc-cinema-footer"><span>HUMAN AUTHORITY / PRIMARY</span><span>DECISION MODE / ASSISTIVE</span><span>PROVENANCE / REQUIRED</span></footer>
    </main>
  );
}
