import React, { useEffect, useId, useRef, useState } from "react";
import { PRINCIPLES, SOURCE_ROOT, MOVEMENT_ART } from "../lib/sovereignTwelve.mjs";
import "./SovereignTwelve.css";
import PrinciplePlate from "./PrinciplePlate.jsx";
import SovereignCognitiveJourney from "./SovereignCognitiveJourney.jsx";

const ART_ROOT = `${import.meta.env.BASE_URL}qc-assets/cinematic/`;

export function SovereignHall({ className = "" }) {
  return (
    <picture className={className} data-qc-hall>
      <source media="(max-width: 760px)" srcSet={ART_ROOT + "hall-mobile.webp"} />
      <img src={ART_ROOT + "hall-desktop.webp"} alt="" width={1600} height={900}
        decoding="async" fetchPriority="high" />
    </picture>
  );
}

function SovereignCoreBanner() {
  return <picture className="qc-twelve-core-art" data-qc-core-banner>
    <img src={ART_ROOT + "sovereign-core-1600.webp"}
      srcSet={ART_ROOT + "sovereign-core-1600.webp 1600w, " + ART_ROOT + "sovereign-core-native4k.webp 3840w"}
      sizes="(max-width: 760px) 100vw, (max-width: 1625px) 60vw, 975px"
      alt="Conceptual Sovereign Core sculpture: ten gold-topped bounded-role channels and two graphite unqualified channels orbit an illuminated proof core."
      width={1600} height={900} decoding="async" loading="lazy" />
  </picture>;
}

export default function SovereignTwelve({ placement = "entry" }) {
  const dialog = useRef(null);
  const trigger = useRef(null);
  const titleId = useId();
  const closeButton = useRef(null);
  const governanceHeading = useRef(null);
  const [selected, setSelected] = useState(0);
  const [exhibitionOpen, setExhibitionOpen] = useState(false);
  useEffect(() => { if (exhibitionOpen) closeButton.current?.focus(); }, [exhibitionOpen]);
  const chapter = PRINCIPLES[selected];
  const movement = MOVEMENT_ART[chapter.movement];
  const open = () => {
    if (dialog.current && !dialog.current.open) {
      setExhibitionOpen(true);
      dialog.current.showModal();
    }
  };
  return (
    <>
      <button ref={trigger} type="button" className={"qc-twelve-trigger qc-twelve-trigger-" + placement}
        data-qc-exhibition-trigger={placement} onClick={open} aria-haspopup="dialog">
        {"Explore the Sovereign Twelve"}
      </button>
      <dialog ref={dialog} className="qc-twelve-dialog" aria-label="The Sovereign Twelve"
        data-qc-exhibition={placement} onClose={() => { setExhibitionOpen(false); trigger.current?.focus(); }}>
        {exhibitionOpen && <>
        <header className="qc-twelve-header">
          <span>HERUAHMOSE STUDIOS / QUEEN CALIFIA</span>
          <button type="button" onClick={() => dialog.current?.close()} ref={closeButton}
            aria-label="Close Sovereign Twelve exhibition">Close ×</button>
        </header>
        <section className="qc-twelve-banner qc-twelve-banner-native">
          <div className="qc-twelve-banner-copy">
            <p>QUEEN CALIFIA / SOVEREIGN CYBERAI</p>
            <h2 id={titleId}>The Sovereign Twelve</h2>
            <p className="qc-twelve-thesis">Intelligence does not confer authority.</p>
            <p className="qc-twelve-provenance">Original Sovereign Core concept sculpture · Direct native 3840 × 2160 render, responsive 1600 × 900 derivative. Not physical hardware, an operating facility or live telemetry.</p>
          </div>
          <SovereignCoreBanner />
        </section>
        <p className="qc-twelve-boundary">
          A read-only exhibition of Queen Califia’s cognitive architecture, governance controls and source-backed test cases.
          No live telemetry, authentication, approval, or action execution occurs here.
          Source tests can be reproduced in a configured development environment;
          they are not executed by this exhibition.
        </p>
        <SovereignCognitiveJourney onGoToGovernance={() => {
          governanceHeading.current?.focus({preventScroll:true});
          governanceHeading.current?.scrollIntoView({behavior:"instant",block:"start"});
        }} />
        <h3 tabIndex={-1} ref={governanceHeading} className="qc-twelve-governance-title">The twelve governance controls</h3>
        <div className="qc-twelve-layout">
          <nav aria-label="Twelve governance principles" className="qc-twelve-index">
            {PRINCIPLES.map((item, index) => (
              <button key={item.id} type="button" data-qc-principle={item.id}
                aria-pressed={selected === index} onClick={() => setSelected(index)}>
                <span className="qc-twelve-numeral">{item.id}</span>
                <span><small>{item.movement}</small>{item.principle}</span>
              </button>
            ))}
          </nav>
          <article className="qc-twelve-detail" data-qc-chapter={chapter.id} aria-labelledby={titleId + "-chapter"}>
            <div className="qc-twelve-chapter-copy">
            <p className="qc-twelve-eyebrow">CHAPTER {chapter.id} / {chapter.movement.toUpperCase()}</p>
            <div className="qc-twelve-display-number" aria-hidden="true">{chapter.id}</div>
            <h3 id={titleId + "-chapter"}>{chapter.title}</h3>
            <p className="qc-twelve-principle">{chapter.principle}</p>
            <p>{chapter.description}</p>
            </div>
            <div className="qc-twelve-visual">
              {exhibitionOpen && movement && (
                <figure className="qc-movement-art" data-qc-movement-art={chapter.movement}>
                  <img key={movement.name} src={ART_ROOT + movement.name} alt={movement.alt}
                    width={movement.width} height={movement.height} decoding="async" loading="lazy" />
                  <figcaption><strong>{movement.title}</strong><span>AI-generated conceptual environment · Not an operating facility. 1280 × 720 delivery from 1672 × 941 source.</span></figcaption>
                </figure>
              )}
              <PrinciplePlate id={chapter.id} />
            </div>
            <div className="qc-twelve-proof">
              <p className="qc-twelve-eyebrow">REPRODUCIBLE TEST CASE</p>
              <p>{chapter.experiment}</p>
              <code>python -m pytest {chapter.testFile} -k {chapter.test}</code>
              <div className="qc-twelve-links">
                <a href={SOURCE_ROOT + chapter.source} target="_blank" rel="noopener noreferrer">Review implementation ↗</a>
                <a href={SOURCE_ROOT + chapter.testFile + "#L" + chapter.line} target="_blank" rel="noopener noreferrer">Review exact test ↗</a>
              </div>
            </div>
            <p className="qc-twelve-footnote">Source revision pinned to {SOURCE_ROOT.split("/").at(-2).slice(0, 12)}. Code evidence is not independent operational certification.</p>
            <div className="qc-twelve-pagination">
              <button type="button" disabled={selected === 0} onClick={() => setSelected(v => v - 1)}>← Previous</button>
              <span aria-live="polite">{chapter.id} / 12</span>
              <button type="button" disabled={selected === PRINCIPLES.length - 1} onClick={() => setSelected(v => v + 1)}>Next →</button>
            </div>
          </article>
        </div>
        <footer className="qc-twelve-footer">
          Biomimetic parallels remain interpretive; canonical cranial-nerve assignments are not asserted here. Queen Califia’s cognitive registry and these governance controls are distinct engineering structures.
        </footer>
        </>}
      </dialog>
    </>
  );
}
