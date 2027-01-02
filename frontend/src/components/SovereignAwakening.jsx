import EquipmentPhoto from "./EquipmentPhoto.jsx";
import SovereignTwelve from "./SovereignTwelve.jsx";
import React, { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { motion, useReducedMotion } from "framer-motion";
import QueenCalifiaAvatar from "./QueenCalifiaAvatar.jsx";
import { useSound } from "../contexts/SoundContext.jsx";

import replay from "./publicReplay.json";

const sceneIds = ["califia","ridge","motion","vow","mirror"];
const frames = [
  ["crown", "Queen Califia", "Two replies from Queen Califia’s local conversation engine. Choose a recorded prompt.",
   "Queen Califia personified in circuit gold beside a server cabinet.", "Voice"],
  ["ridge", "Who can ask?", "A viewer proposes isolating the dispatch computer.",
   "A gold orbital diagram shows a viewer denied at the role check.", "Role"],
  ["motion", "One hundredth short", "The policy threshold is 0.92.",
   "The replay marks the analyst’s 0.91 below the configured 0.92 floor.", "Score"],
  ["vow", "A changed record", "One score was edited in a copy of the audit log.",
   "Four linked paths represent four verified records.", "Audit"],
  ["califia", "Who decides?", "The replay ends before anyone takes action.",
   "A reviewer looks at the monitor beside a portrait of Califia.", "Review"],
];

// Preserve the owner's original portrait as the opening. The active sequence
// follows QC's own intelligence and human oversight; fantasy scenes stay out.
const classicArt = [
  ["crown", "Queen Califia · Sovereign portrait", "", "Queen Califia in her original filigree crown and folded indigo mantle."],
  ["sovereign-core", "The Sovereign Core", "", "Original conceptual QC sculpture: ten gold-topped bounded-role channels and two graphite unqualified channels surround the proof core."],
  ["evidence-weave", "The evidence weave", "", "Four linked technical modules distinguish source records, contextual binding, proof, and human review; an unresolved path stops at a visible hold."],
  ["authority-gate", "The authority gate", "", "Two independent verification gates lead to a separate human authority control; uncertainty remains isolated."],
  ["califia", "The intelligence behind the interface", "", "Queen Califia in a blue and gold diadem beside a server cabinet."],
];
const nativePlates = new Set(["sovereign-core", "evidence-weave", "authority-gate"]);
const base = import.meta.env.BASE_URL;
const replayMode = () => new URLSearchParams(window.location.search).get("replay") === "1" ||
  sceneIds.includes(window.location.hash.slice(1));

function ReplayArtwork({ file, reduce, artFrames = frames, onDecoded, onPresented, classic = false }) {
  const [deck, setDeck] = useState({ current: file, previous: null });
  const pending = useRef(null);
  const front = useRef(null);

  useLayoutEffect(() => {
    const img = pending.current;
    if (deck.current === file || !img) return;
    let active = true;
    const promote = async () => {
      try {
        await img.decode();
      } catch {
        // Keep the previous frame if the current request cannot be decoded.
        return;
      }
      if (!active || img !== pending.current || img.naturalWidth === 0) return;
      active = false;
      setDeck({ current: file, previous: deck.current });
    };
    img.addEventListener("load", promote);
    void promote();
    return () => {
      active = false;
      img.removeEventListener("load", promote);
    };
  }, [deck.current, file]);

  useLayoutEffect(() => {
    const incoming = front.current;
    if (reduce || !deck.previous || !incoming?.animate) return;
    // Do not depend on two painted CSS states: even a cached image gets one
    // finite, owned reveal, with the decoded previous frame below it.
    const reveal = incoming.animate(classic ? [{ opacity: 0 }, { opacity: 1 }] : [
      { opacity: 0, transform: "scale(1.025)", filter: "saturate(.88)" },
      { opacity: .9, transform: "scale(1.005)", filter: "saturate(.98)", offset: .72 },
      { opacity: 1, transform: "scale(1)", filter: "saturate(1)" },
    ], { duration: 440, easing: "cubic-bezier(.22,.7,.2,1)" });
    return () => reveal.cancel();
  }, [classic, deck.current, deck.previous, reduce]);

  useEffect(() => {
    if (deck.current === file) onDecoded?.(deck.current);
  }, [deck.current, file, onDecoded]);

  useEffect(() => {
    const image = front.current;
    if (!onPresented || !image || deck.current !== file) return;
    let current = true;
    void image.decode().then(() => {
      if (current && front.current === image && image.naturalWidth > 0) {
        onPresented({ file, at: performance.now() });
      }
    }).catch(() => { /* The portal's finite timeout handles an unreadable frame. */ });
    return () => { current = false; };
  }, [deck.current, file, onPresented]);

  const layers = [...new Set([deck.previous, file, deck.current])].filter(Boolean);
  return (
    <div className="sovereign-art">
      {layers.map((name) => {
        const current = name === deck.current;
        const loading = !current && name === file;
        const alt = current && name === file ? artFrames.find(([id]) => id === name)?.[3] : "";
        const isNative = classic && nativePlates.has(name);
        const source = base + "studio/" + (classic ? "classic/" : "") + name;
        const nativeRoot = base + "qc-assets/cinematic/" + name + "-";
        return (
          <img key={name} ref={loading ? pending : current ? front : null}
            data-studio="califia" data-art-file={name}
            data-art-layer={current ? "current" : loading ? "pending" : "previous"}
            width={isNative ? 1600 : classic ? 1672 : 3840} height={isNative ? 900 : classic ? 941 : 2160} src={isNative ? nativeRoot + "1600.webp" : source + ".webp"}
            srcSet={isNative ? nativeRoot + "1600.webp 1600w, " + nativeRoot + "native4k.webp 3840w" : classic ? undefined : source + ".webp 1672w, " + source + "-uhd.webp 3840w"}
            sizes={isNative ? "(max-width: 760px) 88vw, (max-aspect-ratio: 1/1) 88vw, (max-width: 2790px) 52vw, 1330px" : classic ? undefined : "100vw"} fetchPriority="high" alt={alt}
            aria-hidden={alt ? undefined : true} />
        );
      })}
    </div>
  );
}

function ClassicLinkArrow() {
  return <svg className="qc-classic-nav-arrow" viewBox="0 0 16 16" aria-hidden="true" focusable="false" fill="none">
    <path d="M3.5 12.5l9-9M6 3.5h6.5V10" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" />
  </svg>;
}

function Evidence({step,choice,setChoice}) {
  const voice = step === 0;
  const row = replay.requests[step === 1 ? 0 : step === 2 ? choice+1 : 3];
  const prompts = voice ? replay.dialogue.map(item=>item.prompt) :
    step === 2 ? ["0.91", "0.92"] : step === 3 ? ["Original", "Edited copy"] : [];
  return <div className="qc-evidence">
    {prompts.length>0 && <div role="group" aria-label={voice ? "Recorded prompts" : "Compare results"}>
      {prompts.map((prompt,i)=><button type="button" key={prompt} aria-pressed={choice===i}
        onClick={()=>setChoice(i)}>{prompt}</button>)}
    </div>}
    <output aria-live="polite">
      {voice ? <>“{replay.dialogue[choice].reply}”</> : step === 3 ?
        (choice ? "First mismatch · record 0"+replay.firstChanged : replay.verified+" of 4 records verified") :
        <>{row.role} · {row.confidence} / {row.approval ? "Human approval required" : "Denied"}
          <small>{row.rule}</small></>}
    </output>
  </div>
}

const AVATAR_STATE_BY_PHASE = {
  sealed: "idle",
  linking: "active",
  authorized: "staff_raised",
  entering: "ascended",
};

export default function SovereignAwakening({ onComplete, onAwaken, onPlayFilm }) {
  const reduce = !!useReducedMotion();
  const [phase, setPhase] = useState("sealed");
  const [replaying, setReplaying] = useState(replayMode);
  const [artIndex, setArtIndex] = useState(0);
  const [decodedArt, setDecodedArt] = useState("crown");
  const [portalOpening, setPortalOpening] = useState(
    () => document.documentElement.dataset.traiAuthoredEntry === "califia" && !replayMode()
  );
  const [portalPresented, setPortalPresented] = useState(null);
  const portalClock = useRef(null);
  useEffect(() => {
    if (!portalOpening) return;
    if (reduce || replaying || phase !== "sealed") {
      setPortalOpening(false);
      return;
    }
    // Keep original cue points on a warm load. A late frame owns a readable
    // dwell after decode; an unreadable frame yields instead of stalling.
    const now = performance.now();
    const clock = portalClock.current ?? { start: now, requestedAt: now, index: artIndex };
    if (clock.index !== artIndex) {
      clock.index = artIndex;
      clock.requestedAt = now;
    }
    portalClock.current = clock;
    const visible = portalPresented?.file === classicArt[artIndex][0];
    const portalFrames = [0, 1, 2, 3, 4]; // Identity → architecture → evidence → authority → interface.
    const portalStep = portalFrames.indexOf(artIndex);
    if (portalStep < 0) { setPortalOpening(false); return; }
    const cue = [1300, 2600, 3900, 5200, 6500][portalStep];
    const deadline = visible
      ? Math.max(clock.start + cue, portalPresented.at + 720)
      : clock.requestedAt + 3200;
    const timer = setTimeout(() => {
      if (portalStep < portalFrames.length - 1) {
        setArtIndex(portalFrames[portalStep + 1]);
      } else {
        if (!visible) setArtIndex(classicArt.findIndex(([id]) => id === decodedArt));
        setPortalOpening(false);
      }
    }, Math.max(0, deadline - now));
    return () => clearTimeout(timer);
  }, [artIndex, decodedArt, phase, portalOpening, portalPresented, reduce, replaying]);
  const cycleArt = (offset) => {
    setPortalOpening(false);
    setArtIndex(i => (i + classicArt.length + offset) % classicArt.length);
  };
  const [step, show] = useState(() => Math.max(0,sceneIds.indexOf(window.location.hash.slice(1))));
  useEffect(() => {
    const sync = () => {
      setReplaying(replayMode());
      setChoice(0);
      show(Math.max(0,sceneIds.indexOf(window.location.hash.slice(1))));
    };
    window.addEventListener("hashchange",sync);
    return () => window.removeEventListener("hashchange",sync);
  },[]);
  const [choice,setChoice] = useState(0);
  const [, heading, description] = frames[step];
  const atFloor = step === 2 && choice === 1;
  const title = atFloor ? "At the threshold" : heading;
  const body = atFloor
    ? "Reaching the threshold does not authorize action."
    : description;
  const [file] = frames[atFloor ? 4 : step];
  const view = (i) => {
    const n = (i+frames.length)%frames.length;
    setChoice(0);
    show(n);
    window.history.replaceState(window.history.state,"","#"+sceneIds[n]);
  };
  const timerRef = useRef([]);
  const { toggle, enabled, play } = useSound();

  useEffect(() => () => timerRef.current.forEach(clearTimeout), []);

  const awaken = useCallback(() => {
    if (phase === "sealed") {
      setPortalOpening(false);
      // Awakening and audio consent are independent. Sound only plays after
      // the dedicated sound control has been explicitly enabled.
      play("sovereign_awaken");
      onAwaken?.();
      if (reduce) {
        setPhase("authorized");
      } else {
        setPhase("linking");
        timerRef.current.push(setTimeout(() => setPhase("authorized"), 1700));
      }
      return;
    }
    if (phase === "authorized") {
      play("button_click");
      if (reduce) {
        onComplete?.();
      } else {
        setPhase("entering");
        timerRef.current.push(setTimeout(onComplete, 650));
      }
    }
  }, [onAwaken, onComplete, phase, play, reduce]);

  const ready = phase === "authorized";
  const active = phase !== "sealed";
  const avatarState = AVATAR_STATE_BY_PHASE[phase] ?? "idle";
  const portrait = (<motion.div
            className="qc-awaken-portrait"
            data-qc-sovereign-portrait="active-awakening"
            initial={reduce || !replaying ? false : { opacity: 0, scale: 0.94 }}
            animate={{
              opacity: 1,
              scale: active && !reduce ? [1, 1.012, 1] : 1,
              y: active && !reduce ? [0, -3, 0] : 0,
            }}
            transition={reduce ? { duration: 0 } : {
              opacity: { duration: 0.65 },
              scale: active
                ? { duration: 4.6, repeat: Infinity, ease: "easeInOut" }
                : { duration: 0.65 },
              y: active
                ? { duration: 4.6, repeat: Infinity, ease: "easeInOut" }
                : { duration: 0.65 },
            }}
          >
            <QueenCalifiaAvatar
              state={avatarState}
              size={190}
              showLabel={false}
              showStatus={false}
              showDescription={false}
              style={{ pointerEvents: "none", cursor: "default", zIndex: 4 }}
            />
            <span className="qc-awaken-holo-scan" aria-hidden="true" />
            <span className="qc-awaken-phase-chip" aria-hidden="true">
              {avatarState === "idle"
                ? "SENTINEL"
                : avatarState === "active"
                  ? "DEFENSE ACTIVE"
                  : avatarState === "staff_raised"
                    ? "AUTHORITY"
                    : "ASCENDED"}
            </span>
          </motion.div>);
  const command = (<div className="sovereign-actions">
          <button
            type="button"
            onClick={awaken}
            disabled={phase === "linking" || phase === "entering"}
            style={{
              marginTop: 32,
              minWidth: 250,
              padding: "14px 20px",
              border: `1px solid ${ready ? "rgba(125,211,252,.48)" : "rgba(212,175,55,.42)"}`,
              background: ready
                ? "linear-gradient(135deg,rgba(125,211,252,.08),rgba(212,175,55,.035))"
                : "linear-gradient(135deg,rgba(212,175,55,.08),rgba(8,13,22,.8))",
              color: ready ? "#bde9f8" : "#eadca6",
              font: "700 10px/1 'JetBrains Mono',monospace",
              letterSpacing: ".2em",
              cursor: phase === "linking" ? "wait" : "pointer",
              opacity: phase === "linking" ? 0.6 : 1,
            }}
          >
            {phase === "sealed"
              ? "AWAKEN SOVEREIGN INTELLIGENCE"
              : phase === "linking"
                ? "LINKING INTELLIGENCE LATTICE…"
                : "ENTER COMMAND FIELD"}
          </button>

          <button
            type="button"
            onClick={toggle}
            aria-pressed={enabled}
            data-qc-sound={enabled ? "on" : "off"}
            style={{
              marginTop: 12,
              padding: "9px 14px",
              border: "1px solid rgba(125,211,252,.2)",
              background: "rgba(4,8,14,.54)",
              color: enabled ? "#bde9f8" : "#8091aa",
              font: "600 8px/1 'JetBrains Mono',monospace",
              letterSpacing: ".18em",
              cursor: "pointer",
            }}
          >
            {enabled ? "SOUND /// ON" : "SOUND /// OFF · ENABLE"}
          </button>
          {onPlayFilm && phase === "sealed" && <button type="button" className="qc-play-film" onClick={onPlayFilm}>Play intro</button>}
          </div>);

  return (
    <main
      className="qc-sovereign-awakening"
      data-qc-opening={replaying ? "replay" : "classic"}
      data-qc-portal-opening={portalOpening && !reduce && !replaying && phase === "sealed" ? "playing" : undefined}
      data-qc-awakening-phase={phase}
      data-qc-awakening-avatar-state={avatarState}
      style={{
        position: "fixed",
        inset: 0,
        zIndex: 100,
        overflowX: "hidden",
        overflowY: "auto",
        color: "#e8edf7",
        background: "#020407",
        fontFamily: "'DM Sans', system-ui, sans-serif",
      }}
    >
      <EquipmentPhoto name="board" />
      <style>{`
        .qc-sovereign-awakening:before{content:"";position:absolute;inset:0;pointer-events:none;background:linear-gradient(rgba(125,211,252,.025) 1px,transparent 1px),linear-gradient(90deg,rgba(125,211,252,.025) 1px,transparent 1px);background-size:48px 48px;mask-image:radial-gradient(circle at 50% 48%,#000,transparent 72%)}
        .qc-sovereign-awakening:after{content:"";position:absolute;inset:0;pointer-events:none;background:radial-gradient(circle at 50% 42%,rgba(212,175,55,.12),transparent 20%),radial-gradient(circle at 50% 48%,rgba(14,116,144,.09) 0%,transparent 44%),linear-gradient(180deg,transparent,rgba(0,0,0,.42))}
        .qc-seal-line{position:absolute;left:50%;top:50%;width:1px;height:42%;transform-origin:center top;background:linear-gradient(#d4af37,transparent);opacity:.15}
        .qc-awaken-portrait{width:238px;height:238px;margin:0 auto 26px;position:relative;display:grid;place-items:center;isolation:isolate}
        .qc-awaken-portrait:before{content:"";position:absolute;inset:-20px;border-radius:50%;background:radial-gradient(circle,rgba(0,220,250,.08),transparent 65%);filter:blur(14px);pointer-events:none}
        .qc-awaken-holo-scan{position:absolute;z-index:6;left:16px;right:16px;height:1px;background:linear-gradient(90deg,transparent,rgba(125,211,252,.9),transparent);box-shadow:0 0 14px rgba(125,211,252,.5);mix-blend-mode:screen;pointer-events:none;animation:qc-awaken-holo-scan 3.8s ease-in-out infinite}
        .qc-awaken-phase-chip{position:absolute;z-index:8;left:50%;bottom:-4px;transform:translateX(-50%);white-space:nowrap;border:1px solid rgba(212,175,55,.32);background:rgba(2,4,7,.82);backdrop-filter:blur(12px);padding:5px 9px;font:700 8px/1 'JetBrains Mono',monospace;letter-spacing:.18em;color:#d4af37;text-transform:uppercase}
        @keyframes qc-awaken-holo-scan{0%,100%{top:18%;opacity:.12}50%{top:80%;opacity:.72}}
        @media(max-width:760px){.qc-awaken-telemetry{display:none!important}.qc-awaken-status{grid-template-columns:1fr 1fr!important}.qc-awaken-card{width:min(90vw,26rem)!important}.qc-awaken-portrait{transform:scale(.86);margin-bottom:6px}.qc-awaken-card h1{font-size:clamp(2.35rem,13vw,3.7rem)!important}.qc-awaken-card button{margin-top:24px!important}}
        @media(max-height:700px){.qc-awaken-status{display:none!important}.qc-awaken-portrait{transform:scale(.76);margin-top:-24px;margin-bottom:-18px}.qc-awaken-card button{margin-top:18px!important}}
        @media(prefers-reduced-motion:reduce){.qc-awaken-holo-scan{animation:none;opacity:.2}}
      `}</style>

      {!replaying ? (
        <div className="qc-classic">
          <header className="qc-classic-rail">
            <span>QC / SOVEREIGN COGNITIVE DEFENSE</span>
            <nav aria-label="Queen Califia public experiences">
              <a href={base + "?replay=1#califia"}>Evidence replay <ClassicLinkArrow /></a>
              <a href={base + "?classroom=1"}>Classroom <ClassicLinkArrow /></a>
              <a href={base + "?classroom=1#workshop"}>Workshops <ClassicLinkArrow /></a>
              <a href={base + "?command=1"}>Command Field <ClassicLinkArrow /></a>
              <SovereignTwelve placement="entry" />
            </nav>
          </header>
          <div className="qc-classic-stage" data-qc-primary-story="true">
            <motion.section className="qc-classic-awaken"
              animate={phase === "entering" && !reduce ? { opacity:0, y:-18 } : { opacity:1, y:0 }}>
              {portrait}
              <p className="qc-classic-state" aria-live="polite">
                {phase === "sealed" ? "Sovereign identity / Sentinel"
                  : phase === "linking" ? "Intelligence lattice / Linking"
                  : ready ? "Human authority / Acknowledged" : "Command field / Opening"}
              </p>
              <h1>Queen Califia</h1>
              <p className="qc-classic-description">
                Sovereign cybersecurity intelligence. Evidence first. Human authority remains.
              </p>
              <p className="qc-classic-cognitive-status">10 bounded callable roles · 2 unqualified roles.<br/>Public experience; runtime authorization is separate.</p>
              {command}
            </motion.section>
            <figure className="qc-classic-gallery" aria-label="Queen Califia artwork">
              <div className="qc-classic-picture">
                <ReplayArtwork file={classicArt[artIndex][0]} reduce={reduce}
                  artFrames={classicArt} onDecoded={setDecodedArt}
                  onPresented={portalOpening ? setPortalPresented : undefined} classic />
              </div>
              <figcaption>
                <span aria-live="polite">{classicArt.find(([id]) => id === decodedArt)?.[1]} · {nativePlates.has(decodedArt) ? "Original native UHD concept render · Not physical hardware" : "Original AI concept"}</span>
                <a href={base + "?replay=1#califia"}>View evidence story <ClassicLinkArrow /></a>
              </figcaption>
              <div className="qc-classic-film" role="group" aria-label="Artwork sequence">
                <button type="button" aria-label="Previous artwork" onClick={() => cycleArt(-1)}>←</button>
                <span>0{classicArt.findIndex(([id]) => id === decodedArt)+1} / 0{classicArt.length}</span>
                <button type="button" aria-label="Next artwork" onClick={() => cycleArt(1)}>→</button>
              </div>
            </figure>
          </div>
        </div>
      ) : (
      <div className="sovereign-page" data-step={step}>
        <ReplayArtwork file={file} reduce={reduce} />
        <header className="sovereign-rail">
          <a href={base}>← Sovereign Awakening</a>
          <span>QC <i>/</i> SOVEREIGN COGNITIVE DEFENSE</span>
          <a href="?classroom=1">Train a model ↗</a><a href="?classroom=1#workshop">Workshops ↗</a>
        </header>
        <motion.section className="qc-awaken-card"
          animate={phase === "entering" && !reduce ? { opacity:0, y:-18 } : {opacity:1, y:0}}>
          {portrait}

          <div className="sovereign-case" aria-live="polite" aria-atomic="true">
            <p className="sovereign-mark">{step===0?"Local engine  /  Recorded replies":"Dispatch exercise  /  Synthetic inputs"}</p>
            <h1>{step===0?<>Queen <em>Califia</em></>:title}</h1>
            {step!==0 && <p>{body}</p>}
          </div>
          <Evidence step={step} choice={choice} setChoice={setChoice} />
          {command}
          <SovereignTwelve placement="replay" />
          <a className="replay-link" href={base + "studio/" + file + "-uhd.webp"}>
            Inspect evidence artwork <ClassicLinkArrow />
          </a>
        </motion.section>
        <nav aria-label="Replay a synthetic decision" className="policy-line">
          <div className="rail-head"><span>Human authority &nbsp; / &nbsp; Policy replay</span>
            <div><button type="button" aria-label="Previous scene" onClick={()=>view(step-1)}>←</button>
            <button type="button" aria-label="Next scene" onClick={()=>view(step+1)}>→</button></div>
          </div>
          <div className="steps">{frames.map(([id,,, ,name],i)=>
            <button key={id} type="button" aria-label={name} aria-pressed={step===i} onClick={()=>view(i)}>
              <small>0{i+1}</small> <span>{name}</span>
            </button>)}</div>
        </nav>
      </div>
      )}

    </main>
  );
}
