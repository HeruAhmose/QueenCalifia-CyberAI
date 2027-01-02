import React, { useCallback, useEffect, useRef, useState } from "react";
import { useReducedMotion } from "framer-motion";
import { useSound } from "../contexts/SoundContext.jsx";
import "./SovereignFilm.css";

const base = import.meta.env.BASE_URL;
const art = base + "qc-assets/cinematic/";

// Every frame is the project's own artwork, served with the page.
const SCENES = [
  { id: "hall", src: art + "hall-desktop.webp", small: art + "hall-mobile.webp", line: "Every system keeps a record.", hold: 3200 },
  { id: "archive", src: art + "continuity.webp", line: "She starts with the evidence.", hold: 3200 },
  { id: "observatory", src: art + "form.webp", line: "She asks what it means.", hold: 3200 },
  { id: "core", src: art + "sovereign-core-1600.webp", line: "She advises. You decide.", hold: 3200 },
  { id: "queen", src: base + "studio/classic/crown.webp", line: "Queen Califia", title: true, hold: 5200 },
];
const LOAD_LIMIT = 4000;

/** Full-screen opening film. A modal dialog supplies focus containment and Escape. */
export default function SovereignFilm({ onDone }) {
  const reduce = !!useReducedMotion();
  const dialog = useRef(null);
  const images = useRef([]);
  const finished = useRef(false);
  const [scene, setScene] = useState(0);
  const [shown, setShown] = useState(false);
  const { enabled, toggle, play } = useSound();

  const finish = useCallback(() => {
    if (finished.current) return;
    finished.current = true;
    if (dialog.current?.open) dialog.current.close();
    onDone?.();
  }, [onDone]);

  useEffect(() => {
    if (dialog.current && !dialog.current.open) dialog.current.showModal();
  }, []);

  // A scene's clock starts when its picture is ready; one that never loads is passed over.
  useEffect(() => {
    let live = true;
    let timer;
    const next = () => { if (live) scene < SCENES.length - 1 ? setScene(scene + 1) : finish(); };
    const begin = () => {
      if (!live) return;
      clearTimeout(timer);
      setShown(true);
      timer = setTimeout(next, SCENES[scene].hold);
    };
    timer = setTimeout(next, LOAD_LIMIT);
    const image = images.current[scene];
    image?.decode().then(begin, () => { if (live) { clearTimeout(timer); next(); } });
    return () => { live = false; clearTimeout(timer); };
  }, [scene, finish]);

  useEffect(() => {
    if (shown) play(SCENES[scene].title ? "sovereign_awaken" : "tab_switch");
  }, [scene, shown, play]);

  const current = SCENES[scene];
  return (
    <dialog ref={dialog} className="qc-film" aria-label="Queen Califia opening film" data-qc-film={current.id}
      data-still={reduce || undefined} onClose={finish}>
      {SCENES.map((item, index) => (
        <picture key={item.id} className="qc-film-frame" data-active={shown && index === scene || undefined}>
          {item.small && <source media="(max-width: 760px)" srcSet={item.small} />}
          <img ref={(node) => { images.current[index] = node; }} src={item.src} alt="" decoding="async" />
        </picture>
      ))}
      <div className="qc-film-words" key={current.id} aria-live="polite">
        {current.title ? <>
          <h1>{current.line}</h1>
          <p>Sovereign cybersecurity intelligence</p>
        </> : <p className="qc-film-line">{current.line}</p>}
      </div>
      <div className="qc-film-controls">
        <div className="qc-film-progress" aria-hidden="true">
          {SCENES.map((item, index) => <i key={item.id} data-state={index < scene ? "done" : index === scene && shown ? "now" : "next"}
            style={{ "--hold": item.hold + "ms" }} />)}
        </div>
        <button type="button" onClick={toggle} aria-pressed={enabled}>{enabled ? "Sound on" : "Sound off"}</button>
        <button type="button" onClick={finish} autoFocus>{current.title ? "Enter" : "Skip intro"}</button>
      </div>
      <small className="qc-film-credit">Original AI concept art</small>
    </dialog>
  );
}
