/**
 * TRAI Organism Protocol v5
 *
 * Independent worlds, one shared navigation organism.
 * Cross-origin transitions use paired departure/arrival choreography.
 * Same-origin SPA transitions can opt into the View Transition API.
 */
(function () {
  "use strict";

  var VERSION = "5.3.0";
  var script = document.currentScript;

  if (!script) return;
  if (window.TRAIOrganismV5 && window.TRAIOrganismV5.version === VERSION) return;

  var SELF = script.dataset.traiWorld || "trai";
  var STATIC_NAVIGATION = script.dataset.traiStatic === "true";
  var manifestUrl =
    script.dataset.traiManifest ||
    new URL("trai-organism-v5.json", script.src).href;
  var reducedMotion =
    window.matchMedia &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var legacyHost = ["manus", "computer"].join(".");
  var protocolSearch = new URL(window.location.href).searchParams;
  var pendingArrival =
    (protocolSearch.get("trai_v") === "5" ||
      protocolSearch.get("trai_v") === "5.2") &&
    protocolSearch.get("trai_to") === SELF;
  var arrivalStarted = performance.now();
  var arrivalInterrupted = document.hidden;
  var arrivalInputEvents = ["pointerdown", "keydown", "wheel", "touchstart"];
  function observeArrivalInput(event) {
    if (event.isTrusted) arrivalInterrupted = true;
  }
  function observeArrivalVisibility() {
    if (document.hidden) arrivalInterrupted = true;
  }
  function releaseArrivalObservers() {
    arrivalInputEvents.forEach(function (kind) {
      window.removeEventListener(kind, observeArrivalInput, true);
    });
    document.removeEventListener("visibilitychange", observeArrivalVisibility);
  }
  if (pendingArrival) {
    arrivalInputEvents.forEach(function (kind) {
      window.addEventListener(kind, observeArrivalInput, { capture: true, passive: true });
    });
    document.addEventListener("visibilitychange", observeArrivalVisibility);
    window.setTimeout(releaseArrivalObservers, 4300);
  }

  var state = {
    manifest: null,
    worlds: new Map(),
    current: null,
    dialog: null,
    launcher: null,
    selected: null,
    previousFocus: null,
    transitionNode: null,
    routePath: window.location.pathname + window.location.search + window.location.hash,
    busy: false
  };

  var CSS = String.raw`
:root {
  --trai-v5-gold: #d6a33a;
  --trai-v5-bone: #f4ede0;
  --trai-v5-ink: #040609;
  --trai-v5-panel: rgba(7, 10, 15, 0.965);
}
.trai-v5-launcher,
.trai-v5-dialog,
.trai-v5-transition,
.trai-v5-internal-pulse {
  font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
}
.trai-v5-launcher {
  position: fixed;
  right: max(1rem, env(safe-area-inset-right));
  bottom: max(1rem, env(safe-area-inset-bottom));
  z-index: 2147482000;
  min-height: 44px;
  max-width: min(78vw, 19rem);
  display: inline-flex;
  align-items: center;
  gap: .7rem;
  padding: .62rem .85rem;
  color: var(--trai-v5-bone);
  background:
    linear-gradient(180deg, rgba(12, 16, 23, .96), rgba(5, 8, 13, .96));
  border: 1px solid color-mix(in srgb, var(--trai-v5-current, var(--trai-v5-gold)) 44%, transparent);
  border-radius: 999px;
  box-shadow:
    0 18px 50px rgba(0, 0, 0, .34),
    0 0 34px color-mix(in srgb, var(--trai-v5-current, var(--trai-v5-gold)) 12%, transparent);
  backdrop-filter: blur(18px) saturate(1.15);
  cursor: pointer;
  isolation: isolate;
  transition: transform .28s cubic-bezier(.16,1,.3,1), border-color .28s ease, box-shadow .28s ease;
}
.trai-v5-launcher[data-trai-self="techbridge"] {
  right: auto;
  left: max(1rem, env(safe-area-inset-left));
}
.trai-v5-launcher:hover {
  transform: translateY(-2px);
  border-color: color-mix(in srgb, var(--trai-v5-current, var(--trai-v5-gold)) 72%, transparent);
  box-shadow:
    0 22px 60px rgba(0, 0, 0, .38),
    0 0 48px color-mix(in srgb, var(--trai-v5-current, var(--trai-v5-gold)) 18%, transparent);
}
.trai-v5-launcher:focus-visible,
.trai-v5-dialog :focus-visible {
  outline: 2px solid var(--trai-v5-focus, #f1ca72);
  outline-offset: 3px;
}
.trai-v5-launcher__glyph {
  position: relative;
  width: 1.55rem;
  height: 1.55rem;
  flex: none;
  border-radius: 50%;
  border: 1px solid var(--trai-v5-current, var(--trai-v5-gold));
  box-shadow: inset 0 0 18px color-mix(in srgb, var(--trai-v5-current, var(--trai-v5-gold)) 14%, transparent);
}
.trai-v5-launcher__glyph::before,
.trai-v5-launcher__glyph::after {
  content: "";
  position: absolute;
  inset: 4px;
  border: 1px solid color-mix(in srgb, var(--trai-v5-current, var(--trai-v5-gold)) 65%, transparent);
  border-radius: 50%;
  transform: rotate(58deg) scaleX(.47);
}
.trai-v5-launcher__glyph::after {
  transform: rotate(-58deg) scaleX(.47);
}
.trai-v5-launcher__copy {
  min-width: 0;
  display: grid;
  gap: .06rem;
  text-align: left;
}
.trai-v5-launcher__eyebrow {
  color: color-mix(in srgb, var(--trai-v5-current, var(--trai-v5-gold)) 85%, white);
  font: 700 .58rem/1.1 ui-monospace, SFMono-Regular, Menlo, monospace;
  letter-spacing: .19em;
  text-transform: uppercase;
}
.trai-v5-launcher__world {
  overflow: hidden;
  color: rgba(244, 237, 224, .82);
  font-size: .73rem;
  line-height: 1.2;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.trai-v5-dialog {
  width: min(70rem, calc(100vw - 1.25rem));
  max-height: min(50rem, calc(100vh - 1.25rem));
  padding: 0;
  color: var(--trai-v5-bone);
  background: transparent;
  border: 0;
  overflow: visible;
}
.trai-v5-dialog::backdrop {
  background:
    radial-gradient(circle at 50% 35%, rgba(34, 52, 76, .22), transparent 42%),
    rgba(2, 4, 7, .84);
  backdrop-filter: blur(16px) saturate(.9);
}
.trai-v5-shell {
  position: relative;
  max-height: min(50rem, calc(100vh - 1.25rem));
  overflow: auto;
  scroll-padding-block-start: 8rem;
  border: 1px solid rgba(214, 163, 58, .27);
  border-radius: 1.35rem;
  background:
    radial-gradient(circle at 10% 0%, color-mix(in srgb, var(--trai-v5-current, #d6a33a) 12%, transparent), transparent 34%),
    radial-gradient(circle at 90% 10%, rgba(66, 153, 225, .09), transparent 30%),
    linear-gradient(145deg, rgba(8, 12, 18, .99), rgba(4, 7, 11, .985));
  box-shadow: 0 42px 120px rgba(0, 0, 0, .62);
}
.trai-v5-shell::before {
  content: "";
  position: absolute;
  inset: 0;
  pointer-events: none;
  border-radius: inherit;
  background-image:
    linear-gradient(rgba(255,255,255,.018) 1px, transparent 1px),
    linear-gradient(90deg, rgba(255,255,255,.018) 1px, transparent 1px);
  background-size: 36px 36px;
  mask-image: radial-gradient(circle at center, black, transparent 82%);
}
.trai-v5-head {
  position: sticky;
  top: 0;
  z-index: 4;
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 14rem) auto;
  align-items: center;
  gap: .75rem;
  padding: 1rem 1.25rem;
  background: #090f16;
}
.trai-v5-head__kicker {
  color: color-mix(in srgb, var(--trai-v5-current, #d6a33a) 78%, white);
  font: 700 .62rem/1.2 ui-monospace, SFMono-Regular, Menlo, monospace;
  letter-spacing: .19em;
  text-transform: uppercase;
}
.trai-v5-head h2 {
  margin: .25rem 0 0;
  color: #fffaf2;
  font: 650 clamp(1.4rem, 3.1vw, 2.35rem)/1.04 ui-serif, Georgia, serif;
  letter-spacing: -.025em;
}
.trai-v5-close {
  width: 44px;
  height: 44px;
  flex: none;
  display: grid;
  place-items: center;
  color: rgba(244,237,224,.72);
  background: rgba(255,255,255,.035);
  border: 1px solid rgba(255,255,255,.1);
  border-radius: 50%;
  cursor: pointer;
  transition: transform .2s ease, background .2s ease, color .2s ease;
}
.trai-v5-close:hover {
  transform: rotate(5deg);
  color: white;
  background: rgba(255,255,255,.075);
}

.trai-v5-sound {
  position: relative; z-index: 2;
  display: flex; flex-wrap: wrap; align-items: center; gap: .4rem .55rem;
  padding: .3rem 1.25rem .65rem;
}
.trai-v5-sound[hidden], .trai-v5-sound button[hidden] { display: none !important; }
.trai-v5-sound button {
  appearance: none; min-height: 44px; padding: .45rem .66rem;
  display: inline-flex; gap: .45rem; align-items: center; justify-content: center;
  border: 1px solid rgba(243, 225, 193, .24); border-radius: .65rem; cursor: pointer;
  background: rgba(245, 236, 219, .055); color: #f4e9d7; font: 650 .76rem/1.3 system-ui, sans-serif;
}
.trai-v5-sound__toggle span { color: #d9ceb9; }
.trai-v5-sound__toggle[aria-pressed="true"] { border-color: #b59967; }
.trai-v5-sound__toggle[aria-pressed="true"] span { color: #f8d78f; }
.trai-v5-sound__status { color: #e9d9be; font: .74rem/1.35 system-ui, sans-serif; }
.trai-v5-sound__status:empty { display: none; }
.trai-v5-body {
  position: relative;
  z-index: 2;
  display: grid;
  grid-template-columns: minmax(0, 1.18fr) minmax(18rem, .82fr);
  gap: 1rem;
  padding: .2rem 1.25rem 1.25rem;
}
.trai-v5-worlds {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: .65rem;
  align-content: start;
}
.trai-v5-world {
  position: relative;
  min-height: 7.5rem;
  padding: .95rem;
  text-align: left;
  color: rgba(244,237,224,.82);
  background: linear-gradient(145deg, rgba(255,255,255,.04), rgba(255,255,255,.018));
  border: 1px solid rgba(255,255,255,.08);
  border-radius: 1rem;
  overflow: hidden;
  cursor: pointer;
  transition:
    transform .3s cubic-bezier(.16,1,.3,1),
    border-color .3s ease,
    background .3s ease,
    box-shadow .3s ease;
}
.trai-v5-world::before {
  content: "";
  position: absolute;
  width: 7rem;
  height: 7rem;
  right: -2rem;
  bottom: -3rem;
  border-radius: 50%;
  background: radial-gradient(circle, var(--world-accent) 0, transparent 68%);
  opacity: .13;
  filter: blur(4px);
}
.trai-v5-world:hover,
.trai-v5-world[data-selected="true"] {
  transform: translateY(-2px);
  border-color: color-mix(in srgb, var(--world-accent) 52%, transparent);
  background: linear-gradient(145deg, color-mix(in srgb, var(--world-accent) 8%, rgba(255,255,255,.035)), rgba(255,255,255,.018));
  box-shadow: 0 18px 34px rgba(0,0,0,.22), 0 0 28px color-mix(in srgb, var(--world-accent) 10%, transparent);
}
.trai-v5-world[data-current="true"] {
  cursor: default;
  border-color: color-mix(in srgb, var(--world-accent) 60%, transparent);
}
.trai-v5-world__index {
  display: block;
  margin-bottom: .55rem;
  color: var(--world-accent);
  font: 700 .58rem/1 ui-monospace, SFMono-Regular, Menlo, monospace;
  letter-spacing: .16em;
}
.trai-v5-world strong {
  display: block;
  color: #fffaf1;
  font-size: .95rem;
  line-height: 1.12;
}
.trai-v5-world span {
  display: block;
  margin-top: .35rem;
  color: rgba(244,237,224,.5);
  font-size: .72rem;
  line-height: 1.3;
}
.trai-v5-detail {
  position: sticky;
  top: 5rem;
  min-height: 21rem;
  align-self: start;
  padding: 1.1rem;
  border: 1px solid color-mix(in srgb, var(--detail-accent, #d6a33a) 28%, transparent);
  border-radius: 1rem;
  background:
    radial-gradient(circle at 100% 0%, color-mix(in srgb, var(--detail-accent, #d6a33a) 14%, transparent), transparent 35%),
    rgba(255,255,255,.025);
}
.trai-v5-detail__role {
  color: var(--detail-accent, #d6a33a);
  font: 700 .61rem/1.2 ui-monospace, SFMono-Regular, Menlo, monospace;
  letter-spacing: .16em;
  text-transform: uppercase;
}
.trai-v5-detail h3 {
  margin: .48rem 0 .3rem;
  color: #fffaf1;
  font: 650 clamp(1.35rem, 2.2vw, 1.8rem)/1.08 ui-serif, Georgia, serif;
}
.trai-v5-detail__thesis {
  margin: 0 0 .85rem;
  color: rgba(244,237,224,.64);
  font-size: .87rem;
  line-height: 1.5;
}
.trai-v5-detail details {
  border-top: 1px solid rgba(255,255,255,.08);
  border-bottom: 1px solid rgba(255,255,255,.08);
  padding: .75rem 0;
}
.trai-v5-detail summary {
  color: rgba(244,237,224,.82);
  cursor: pointer;
  font-size: .79rem;
  font-weight: 650;
}
.trai-v5-detail details p {
  margin: .7rem 0 0;
  color: rgba(244,237,224,.58);
  font-size: .82rem;
  line-height: 1.55;
}
.trai-v5-actions {
  display: flex;
  flex-wrap: wrap;
  gap: .6rem;
  margin-top: 1rem;
}
.trai-v5-enter,
.trai-v5-newtab {
  min-height: 44px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: .35rem;
  padding: .68rem .9rem;
  border-radius: .75rem;
  font-size: .78rem;
  font-weight: 750;
  text-decoration: none;
  cursor: pointer;
}
.trai-v5-enter {
  color: #05070a;
  background: linear-gradient(135deg, color-mix(in srgb, var(--trai-v5-selected, #d6a33a) 42%, white), color-mix(in srgb, var(--trai-v5-selected, #d6a33a) 68%, white));
  border: 0;
  border-radius: 0;
  overflow-wrap: anywhere;
  text-align: center;
  box-shadow: 0 10px 28px color-mix(in srgb, var(--trai-v5-selected, #d6a33a) 18%, transparent);
}
.trai-v5-enter:focus-visible {
  outline: 2px solid #fffaf2;
  outline-offset: 2px;
}
.trai-v5-enter[hidden] { display: none; }
.trai-v5-close { grid-column: -2 / -1; }
@media (max-width: 850px) {
  .trai-v5-shell { scroll-padding-block-start: 11rem; }
  .trai-v5-head { grid-template-columns: minmax(0, 1fr) auto; }
  .trai-v5-head .trai-v5-enter { grid-column: 1 / -1; order: 1; width: 100%; }
}
.trai-v5-newtab {
  color: rgba(244,237,224,.78);
  background: rgba(255,255,255,.035);
  border: 1px solid rgba(255,255,255,.11);
}
.trai-v5-current-note {
  margin-top: 1rem;
  padding: .78rem;
  color: rgba(244,237,224,.58);
  background: rgba(255,255,255,.025);
  border: 1px solid rgba(255,255,255,.08);
  border-radius: .7rem;
  font-size: .76rem;
  line-height: 1.45;
}
.trai-v5-transition {
  --accent: #d6a33a;
  --secondary: #5e86c9;
  position: fixed;
  inset: 0;
  z-index: 2147483600;
  display: grid;
  place-items: center;
  color: #fffaf1;
  background:
    radial-gradient(circle at 50% 50%, color-mix(in srgb, var(--accent) 14%, transparent), transparent 34%),
    linear-gradient(145deg, #030508, #070b12 55%, #020304);
  overflow: hidden;
  pointer-events: all;
  isolation: isolate;
}
.trai-v5-transition::before {
  content: "";
  position: absolute;
  inset: -20%;
  background:
    radial-gradient(circle at 30% 25%, color-mix(in srgb, var(--secondary) 12%, transparent), transparent 28%),
    radial-gradient(circle at 70% 70%, color-mix(in srgb, var(--accent) 10%, transparent), transparent 30%);
  filter: blur(28px);
  animation: trai-v5-breathe 2.2s ease-in-out infinite alternate;
}
.trai-v5-transition[data-phase="departure"] {
  animation: trai-v5-overlay-in .72s cubic-bezier(.16,1,.3,1) both;
}
.trai-v5-transition[data-phase="arrival"] {
  animation: trai-v5-overlay-out 1.15s .1s cubic-bezier(.16,1,.3,1) both;
}
.trai-v5-transition__field {
  position: absolute;
  inset: 0;
  z-index: 1;
}
.trai-v5-transition__copy {
  position: relative;
  z-index: 4;
  width: min(42rem, calc(100vw - 2rem));
  text-align: center;
  padding: 1rem;
  text-shadow: 0 6px 36px rgba(0,0,0,.6);
}
.trai-v5-transition__kicker {
  color: color-mix(in srgb, var(--accent) 82%, white);
  font: 700 .64rem/1.2 ui-monospace, SFMono-Regular, Menlo, monospace;
  letter-spacing: .23em;
  text-transform: uppercase;
}
.trai-v5-transition__copy h2 {
  margin: .55rem 0 .45rem;
  color: #fffaf2;
  font: 650 clamp(2rem, 6vw, 4.7rem)/.95 ui-serif, Georgia, serif;
  letter-spacing: -.045em;
}
.trai-v5-transition__copy p {
  margin: 0 auto;
  max-width: 34rem;
  color: rgba(244,237,224,.62);
  font-size: clamp(.78rem, 2vw, .98rem);
  line-height: 1.5;
}
.trai-v5-transition__route {
  margin-top: .85rem;
  color: rgba(244,237,224,.38);
  font: 650 .58rem/1.3 ui-monospace, SFMono-Regular, Menlo, monospace;
  letter-spacing: .12em;
  text-transform: uppercase;
}
.trai-v5-orbits {
  position: absolute;
  inset: 50%;
  width: 1px;
  height: 1px;
}
.trai-v5-orbits i {
  --i: 0;
  position: absolute;
  width: calc(10rem + var(--i) * 7rem);
  aspect-ratio: 1;
  left: 50%;
  top: 50%;
  border: 1px solid color-mix(in srgb, var(--accent) calc(55% - var(--i) * 7%), transparent);
  border-radius: 50%;
  transform: translate(-50%, -50%) rotate(calc(var(--i) * 19deg)) scaleX(calc(1 - var(--i) * .045));
  animation: trai-v5-orbit calc(7s + var(--i) * 1.2s) linear infinite;
}
.trai-v5-orbits i::after {
  content: "";
  position: absolute;
  width: .42rem;
  height: .42rem;
  top: 50%;
  left: -0.22rem;
  border-radius: 50%;
  background: var(--accent);
  box-shadow: 0 0 18px var(--accent);
}
.trai-v5-lineage {
  position: absolute;
  inset: 0;
}
.trai-v5-lineage i {
  --i: 0;
  position: absolute;
  width: 1px;
  height: 72vh;
  left: calc(8% + var(--i) * 7.4%);
  top: 14%;
  transform-origin: 50% 100%;
  transform: rotate(calc(-24deg + var(--i) * 4deg));
  background: linear-gradient(transparent, color-mix(in srgb, var(--accent) 58%, transparent), transparent);
  box-shadow: 0 0 12px color-mix(in srgb, var(--accent) 18%, transparent);
  animation: trai-v5-thread calc(2.4s + var(--i) * .12s) ease-in-out infinite alternate;
}
.trai-v5-lineage i::after {
  content: "";
  position: absolute;
  left: -.22rem;
  top: calc(12% + var(--i) * 5%);
  width: .46rem;
  height: .46rem;
  border-radius: 50%;
  background: color-mix(in srgb, var(--accent) 70%, white);
  box-shadow: 0 0 20px var(--accent);
}
.trai-v5-phi {
  position: absolute;
  inset: 0;
}
.trai-v5-phi i {
  position: absolute;
  width: var(--s);
  height: var(--s);
  left: var(--x);
  top: var(--y);
  border-radius: 50%;
  background: color-mix(in srgb, var(--accent) 78%, white);
  box-shadow: 0 0 calc(var(--s) * 3.4) color-mix(in srgb, var(--accent) 42%, transparent);
  opacity: var(--o);
  animation: trai-v5-phi-pulse calc(1.7s + var(--n) * .035s) ease-in-out infinite alternate;
}
.trai-v5-crystal {
  position: absolute;
  inset: -6%;
  background:
    linear-gradient(30deg, transparent 47.8%, color-mix(in srgb, var(--accent) 28%, transparent) 48%, color-mix(in srgb, var(--accent) 28%, transparent) 52%, transparent 52.2%) 0 0 / 6rem 10.4rem,
    linear-gradient(150deg, transparent 47.8%, color-mix(in srgb, var(--secondary) 22%, transparent) 48%, color-mix(in srgb, var(--secondary) 22%, transparent) 52%, transparent 52.2%) 0 0 / 6rem 10.4rem,
    linear-gradient(90deg, transparent 47.8%, rgba(255,255,255,.06) 48%, rgba(255,255,255,.06) 52%, transparent 52.2%) 0 0 / 6rem 10.4rem;
  transform: perspective(900px) rotateX(58deg) rotateZ(4deg) scale(1.35);
  transform-origin: center;
  animation: trai-v5-crystal-drift 7s ease-in-out infinite alternate;
  mask-image: radial-gradient(circle at center, black 0 45%, transparent 78%);
}
.trai-v5-command {
  position: absolute;
  inset: 0;
}
.trai-v5-command::before,
.trai-v5-command::after {
  content: "";
  position: absolute;
  left: 50%;
  top: 50%;
  border-radius: 50%;
  transform: translate(-50%, -50%);
}
.trai-v5-command::before {
  width: min(66vw, 42rem);
  aspect-ratio: 1;
  border: 1px solid color-mix(in srgb, var(--accent) 44%, transparent);
  box-shadow:
    inset 0 0 0 3rem transparent,
    0 0 80px color-mix(in srgb, var(--secondary) 12%, transparent);
  background:
    conic-gradient(from 0deg, transparent 0 8%, color-mix(in srgb, var(--accent) 28%, transparent) 8.5% 9%, transparent 9.5% 24%, color-mix(in srgb, var(--secondary) 24%, transparent) 24.5% 25%, transparent 25.5%);
  animation: trai-v5-command-spin 10s linear infinite;
}
.trai-v5-command::after {
  width: min(18vw, 8rem);
  aspect-ratio: 1;
  background: radial-gradient(circle, white 0 1%, var(--accent) 3%, color-mix(in srgb, var(--accent) 28%, transparent) 25%, transparent 70%);
  box-shadow: 0 0 90px color-mix(in srgb, var(--accent) 40%, transparent);
  animation: trai-v5-command-core 1.8s ease-in-out infinite alternate;
}
.trai-v5-command .scan {
  position: absolute;
  inset: 0;
  background: linear-gradient(180deg, transparent 0 46%, color-mix(in srgb, var(--secondary) 40%, transparent) 49.5%, transparent 53%);
  animation: trai-v5-scan 2.2s linear infinite;
}
.trai-v5-bridge {
  position: absolute;
  inset: 0;
  display: grid;
  place-items: center;
}
.trai-v5-bridge svg {
  width: min(88vw, 70rem);
  overflow: visible;
  filter: drop-shadow(0 0 18px color-mix(in srgb, var(--accent) 14%, transparent));
}
.trai-v5-bridge .arch,
.trai-v5-bridge .deck,
.trai-v5-bridge .support {
  fill: none;
  stroke-linecap: round;
  vector-effect: non-scaling-stroke;
}
.trai-v5-bridge .arch {
  stroke: var(--accent);
  stroke-width: 2;
  stroke-dasharray: 1200;
  animation: trai-v5-draw 1.35s cubic-bezier(.16,1,.3,1) both;
}
.trai-v5-bridge .deck {
  stroke: color-mix(in srgb, var(--secondary) 75%, white);
  stroke-width: 1.4;
  stroke-dasharray: 1000;
  animation: trai-v5-draw 1.05s .12s cubic-bezier(.16,1,.3,1) both;
}
.trai-v5-bridge .support {
  stroke: color-mix(in srgb, var(--accent) 65%, transparent);
  stroke-width: 1;
  stroke-dasharray: 300;
  animation: trai-v5-draw .9s .28s ease-out both;
}
.trai-v5-bridge circle {
  fill: var(--accent);
  filter: drop-shadow(0 0 7px var(--accent));
  animation: trai-v5-node 1.3s ease-in-out infinite alternate;
}
.trai-v5-internal-pulse {
  --accent: var(--trai-v5-current, #d6a33a);
  position: fixed;
  inset: 0;
  z-index: 2147481500;
  pointer-events: none;
  background:
    radial-gradient(circle at var(--trai-v5-x, 50%) var(--trai-v5-y, 50%),
      color-mix(in srgb, var(--accent) 17%, transparent),
      transparent 28%),
    linear-gradient(90deg, transparent, color-mix(in srgb, var(--accent) 5%, transparent), transparent);
  opacity: 0;
  animation: trai-v5-internal .52s cubic-bezier(.16,1,.3,1) both;
}
@keyframes trai-v5-overlay-in {
  from { opacity: 0; clip-path: circle(0% at var(--trai-v5-origin-x,50%) var(--trai-v5-origin-y,50%)); }
  to { opacity: 1; clip-path: circle(150% at var(--trai-v5-origin-x,50%) var(--trai-v5-origin-y,50%)); }
}
@keyframes trai-v5-overlay-out {
  0% { opacity: 1; clip-path: circle(150% at 50% 50%); }
  72% { opacity: .92; }
  100% { opacity: 0; clip-path: circle(0% at 50% 50%); visibility: hidden; }
}
@keyframes trai-v5-breathe {
  from { transform: scale(.98) rotate(-1deg); opacity: .65; }
  to { transform: scale(1.05) rotate(1deg); opacity: 1; }
}
@keyframes trai-v5-orbit {
  to { transform: translate(-50%, -50%) rotate(360deg) scaleX(.84); }
}
@keyframes trai-v5-thread {
  from { opacity: .3; filter: blur(.1px); }
  to { opacity: .9; filter: blur(0); }
}
@keyframes trai-v5-phi-pulse {
  from { transform: scale(.55); opacity: calc(var(--o) * .45); }
  to { transform: scale(1.35); opacity: var(--o); }
}
@keyframes trai-v5-crystal-drift {
  from { transform: perspective(900px) rotateX(58deg) rotateZ(1deg) scale(1.28); opacity: .48; }
  to { transform: perspective(900px) rotateX(61deg) rotateZ(7deg) scale(1.42); opacity: .82; }
}
@keyframes trai-v5-command-spin {
  to { transform: translate(-50%, -50%) rotate(360deg); }
}
@keyframes trai-v5-command-core {
  from { transform: translate(-50%, -50%) scale(.84); opacity: .6; }
  to { transform: translate(-50%, -50%) scale(1.12); opacity: 1; }
}
@keyframes trai-v5-scan {
  from { transform: translateY(-55%); }
  to { transform: translateY(55%); }
}
@keyframes trai-v5-draw {
  from { stroke-dashoffset: 1200; opacity: .1; }
  to { stroke-dashoffset: 0; opacity: 1; }
}
@keyframes trai-v5-node {
  from { opacity: .45; transform: scale(.75); transform-box: fill-box; transform-origin: center; }
  to { opacity: 1; transform: scale(1.35); transform-box: fill-box; transform-origin: center; }
}
@keyframes trai-v5-internal {
  0% { opacity: 0; transform: scale(.98); }
  36% { opacity: 1; }
  100% { opacity: 0; transform: scale(1.025); }
}

/* v5.3 cinematic transport: finite source -> destination morphs. */
.trai-v5-transition[data-phase="departure"],
.trai-v5-transition[data-phase="arrival"] {
  animation: none;
}
.trai-v5-transition {
  background:
    radial-gradient(circle at 50% 50%,
      color-mix(in srgb, var(--accent) 16%, transparent),
      transparent 31%),
    radial-gradient(circle at 18% 18%,
      color-mix(in srgb, var(--secondary) 10%, transparent),
      transparent 26%),
    linear-gradient(145deg, #020407, #080d15 52%, #010203);
  will-change: opacity, clip-path, filter, transform;
}
.trai-v5-transition::before { animation: none; }
.trai-v5-transition__veil {
  position: absolute;
  inset: 0;
  z-index: 0;
  background: radial-gradient(ellipse at center,
    transparent 0 29%,
    color-mix(in srgb, var(--accent) 26%, transparent) 29.2% 29.5%,
    transparent 29.7% 43%,
    color-mix(in srgb, var(--secondary) 20%, transparent) 43.2% 43.5%,
    transparent 43.7% 100%);
  pointer-events: none;
}
.trai-v5-transition__axis {
  position: absolute;
  z-index: 3;
  left: 50%;
  top: 50%;
  width: min(78vw, 62rem);
  height: 2px;
  transform: translate(-50%, -50%);
  background:
    linear-gradient(90deg,
      transparent,
      color-mix(in srgb, var(--secondary) 42%, transparent) 14%,
      color-mix(in srgb, var(--accent) 82%, white) 50%,
      color-mix(in srgb, var(--secondary) 42%, transparent) 86%,
      transparent);
  box-shadow:
    0 0 18px color-mix(in srgb, var(--accent) 28%, transparent),
    0 0 64px color-mix(in srgb, var(--secondary) 14%, transparent);
  opacity: .6;
  pointer-events: none;
}
.trai-v5-transition__axis::before,
.trai-v5-transition__axis::after {
  content: "";
  position: absolute;
  top: 50%;
  width: .42rem;
  height: .42rem;
  border-radius: 50%;
  background: color-mix(in srgb, var(--accent) 72%, white);
  box-shadow: 0 0 9px var(--accent);
  transform: translateY(-50%);
}
.trai-v5-transition__axis::before { left: 0; }
.trai-v5-transition__axis::after { right: 0; }
.trai-v5-transition__field {
  position: absolute;
  inset: 0;
  z-index: 1;
  transform-origin: center;
  will-change: opacity, transform, filter;
}
.trai-v5-transition__field--source {
  opacity: .72;
}
.trai-v5-transition__field--destination {
  opacity: 0;
  transform: scale(1.024);
}
.trai-v5-transition .trai-v5-transition__field *,
.trai-v5-transition .trai-v5-transition__field *::before,
.trai-v5-transition .trai-v5-transition__field *::after { animation: none; }
.trai-v5-transition__copy {
  will-change: opacity, transform, filter;
}
.trai-v5-transition__copy h2 {
  text-wrap: balance;
  text-shadow:
    0 6px 36px rgba(0,0,0,.72),
    0 0 44px color-mix(in srgb, var(--accent) 15%, transparent);
}
.trai-v5-transition__route {
  display: inline-flex;
  align-items: center;
  gap: .55rem;
  padding: .42rem .68rem;
  border: 1px solid color-mix(in srgb, var(--accent) 20%, transparent);
  border-radius: 999px;
  background: rgba(2,4,7,.34);
  backdrop-filter: blur(10px);
}
.trai-v5-transition__route::before {
  content: "";
  width: .34rem;
  height: .34rem;
  border-radius: 50%;
  background: var(--accent);
  box-shadow: 0 0 14px var(--accent);
}
.trai-v5-transition[data-phase="arrival"] .trai-v5-transition__copy {
  transform: translateY(0);
}
html[data-trai-v5-internal="true"]::view-transition-old(root) {
  animation: trai-v52-view-old .56s cubic-bezier(.2,.75,.2,1) both;
}
html[data-trai-v5-internal="true"]::view-transition-new(root) {
  animation: trai-v52-view-new .62s cubic-bezier(.16,1,.3,1) both;
}
.trai-v5-internal-pulse {
  background:
    radial-gradient(circle at var(--trai-v5-x, 50%) var(--trai-v5-y, 50%),
      color-mix(in srgb, var(--accent) 24%, transparent),
      color-mix(in srgb, var(--accent) 8%, transparent) 16%,
      transparent 34%),
    repeating-radial-gradient(circle at var(--trai-v5-x, 50%) var(--trai-v5-y, 50%),
      transparent 0 28px,
      color-mix(in srgb, var(--accent) 8%, transparent) 29px 30px,
      transparent 31px 58px);
  animation: trai-v52-internal .72s cubic-bezier(.16,1,.3,1) both;
}
@keyframes trai-v52-view-old {
  0% { opacity: 1; filter: blur(0); transform: scale(1); }
  100% { opacity: 0; filter: blur(7px); transform: scale(.985); }
}
@keyframes trai-v52-view-new {
  0% { opacity: 0; filter: blur(8px); transform: scale(1.018); }
  100% { opacity: 1; filter: blur(0); transform: scale(1); }
}
@keyframes trai-v52-internal {
  0% { opacity: 0; transform: scale(.965); }
  28% { opacity: 1; }
  72% { opacity: .78; }
  100% { opacity: 0; transform: scale(1.045); }
}

@media (max-width: 760px) {
  .trai-v5-body { grid-template-columns: 1fr; }
  .trai-v5-worlds { grid-template-columns: 1fr 1fr; }
  .trai-v5-detail { position: static; min-height: 0; }
}
@media (max-width: 480px) {
  .trai-v5-worlds { grid-template-columns: 1fr; }
  .trai-v5-launcher__world { display: none; }
}
@media (prefers-reduced-motion: reduce) {
  .trai-v5-launcher,
  .trai-v5-world,
  .trai-v5-close {
    transition-duration: .01ms !important;
  }
  .trai-v5-transition,
  .trai-v5-transition *,
  .trai-v5-internal-pulse {
    animation-duration: .01ms !important;
    animation-iteration-count: 1 !important;
  }
}
/* World Portal: the dialog is a single architectural set, not a grid of cards. */
.trai-v5-dialog.trai-v5-observatory {
  inset: 0;
  margin: 0;
  width: 100%;
  max-width: none;
  height: 100dvh;
  max-height: none;
  overflow: hidden;
  background: #080e14;
}
.trai-v5-observatory .trai-v5-shell[data-prestige="true"] {
  height: 100%;
  max-height: none;
  padding: 0;
  border: 0;
  border-radius: 0;
  box-shadow: none;
  background: #080e14;
  display: flex;
  flex-direction: column;
  overscroll-behavior: contain;
}
.trai-v5-observatory .trai-v5-shell::before,
.trai-v5-observatory .trai-v5-shell[data-prestige="true"]::after,
.trai-v5-observatory .trai-v5-shell[data-prestige="true"] .trai-v5-detail::before { content: none; }
.trai-v5-observatory .trai-v5-shell[data-prestige="true"] .trai-v5-head {
  flex: none;
  background: #080e14;
  padding: .85rem clamp(1rem, 3.2vw, 4rem);
  border-bottom: 1px solid #b8926052;
  grid-template-columns: minmax(0,1fr) minmax(12rem, 23rem) auto;
}
.trai-v5-observatory .trai-v5-head h2 { font-size: clamp(1.75rem, 3vw, 3.75rem); }
.trai-v5-observatory .trai-v5-shell[data-prestige="true"] .trai-v5-body {
  flex: 1 0 auto;
  display: grid;
  grid-template-columns: clamp(13rem, 21vw, 22rem) minmax(0, 1fr);
  align-items: stretch;
  gap: 0;
  padding: 0;
}
.trai-v5-observatory .trai-v5-index {
  padding: clamp(1rem, 3.2vw, 3rem);
  border-inline-end: 1px solid #b8926052;
  background: #091219;
}
.trai-v5-observatory .trai-v5-index > p {
  color: #d7bc8f;
  font: 650 .69rem/1.35 ui-monospace, monospace;
  letter-spacing: .14em;
  margin: 0 0 1rem;
}
.trai-v5-observatory .trai-v5-shell[data-prestige="true"] .trai-v5-worlds {
  display: grid; grid-template-columns: 1fr; gap: 0;
}
.trai-v5-observatory .trai-v5-shell[data-prestige="true"] .trai-v5-world,
.trai-v5-observatory .trai-v5-shell[data-prestige="true"] .trai-v5-world:is(:hover, [data-selected="true"]) {
  display: flex;
  align-items: center;
  gap: .72rem;
  width: 100%;
  min-height: 46px;
  padding: .45rem .35rem;
  background: transparent;
  box-shadow: none;
  border: 0;
  border-bottom: 1px solid #d5b58038;
  border-radius: 0;
  transform: none;
  animation: none;
}
.trai-v5-observatory .trai-v5-shell[data-prestige="true"] .trai-v5-world:is(:hover, [data-selected="true"]) {
  background: linear-gradient(90deg,color-mix(in srgb, var(--world-accent) 18%, transparent),transparent);
}
.trai-v5-observatory .trai-v5-world::before,
.trai-v5-observatory .trai-v5-world::after,
.trai-v5-observatory .trai-v5-world > span:last-child,
.trai-v5-observatory .trai-v5-detail__instrument { display: none; }
.trai-v5-observatory .trai-v5-shell[data-prestige="true"] .trai-v5-world__index {
  margin: 0; min-width: 2rem; font-size: .67rem; letter-spacing: .05em;
}
.trai-v5-observatory .trai-v5-shell[data-prestige="true"] .trai-v5-world strong {
  max-width: none; font: 600 .93rem/1.22 system-ui, sans-serif;
}
.trai-v5-observatory .trai-v5-stage {
  min-width: 0;
  position: relative;
  isolation: isolate;
  display: grid;
  grid-template-rows: minmax(19rem, 1fr) auto;
  background: #081016;
}
.trai-v5-observatory .trai-v5-viewport { position: relative; overflow: hidden; min-height: 19rem; }
/* Treat the plate as a view through the opening; the engraving remains a
   separate, legible layer and also works on its own if the photo is absent. */
.trai-v5-observatory .trai-v5-environment {
  position: absolute; z-index: 0; inset: 0; width: 100%; height: 100%;
  object-fit: cover; object-position: var(--obs-photo-focus, 50% 50%);
  opacity: 0; filter: saturate(.86) brightness(.78);
}
.trai-v5-observatory .trai-v5-viewport[data-photo="true"] .trai-v5-environment { opacity: 1; }
.trai-v5-observatory .trai-v5-viewport[data-photo="true"] svg > rect:first-of-type { opacity: .12; }
.trai-v5-observatory .trai-v5-viewport[data-photo="true"] svg > rect:nth-of-type(2) { opacity: .4; }
.trai-v5-observatory .trai-v5-viewport[data-photo="true"] .trai-v5-engraving { opacity: .69; }
.trai-v5-observatory .trai-v5-viewport[data-photo="true"] .trai-v5-engraving path { stroke-width: 2.65; }
.trai-v5-observatory .trai-v5-engraving { stroke: #f3dcb5; }
.trai-v5-observatory .trai-v5-plate-credit {
  position: absolute; z-index: 1; bottom: .6rem; left: .65rem; right: .65rem;
  width: fit-content; max-width: calc(100% - 1.3rem); margin: 0; padding: .24rem .45rem;
  background: #081016ed; color: #f2dec0;
  font: 500 .72rem/1.4 system-ui, sans-serif;
}
.trai-v5-observatory .trai-v5-plate-credit[hidden] { display: none; }
.trai-v5-observatory .trai-v5-plate-credit a { color: inherit; text-decoration: underline; text-underline-offset: .18em; }
.trai-v5-observatory .trai-v5-index-controls { display: none; }
.trai-v5-observatory .trai-v5-viewport svg {
  position: absolute; inset: 0; width: 100%; height: 100%; display: block;
}
.trai-v5-observatory .trai-v5-shell[data-prestige="true"] .trai-v5-detail {
  position: static;
  min-height: 0; padding: 1rem clamp(1rem, 4vw, 4.5rem) 1.25rem;
  border: 0; border-top: 1px solid #b8926052; border-radius: 0;
  box-shadow: none; background: #0a1218;
}
.trai-v5-observatory .trai-v5-shell[data-prestige="true"] .trai-v5-detail h3 {
  margin: .3rem 0; font-size: clamp(1.65rem, 3.25vw, 4rem);
}
.trai-v5-observatory .trai-v5-shell[data-prestige="true"] .trai-v5-detail__thesis {
  max-width: 67ch; margin-bottom: .65rem;
}
.trai-v5-observatory .trai-v5-detail__status {
  color: #f3dfbf; line-height: 1.35; font-size: .67rem; border-radius: 2px;
}
.trai-v5-observatory .trai-v5-sound {
  flex: none; margin: 0; padding: .45rem 1rem; border-top: 1px solid #b8926052;
}
.trai-v5-observatory .trai-v5-stage svg[data-portal-scene] { animation: trai-observatory-reveal .38s ease-out both; }
@keyframes trai-observatory-reveal { from { opacity: .72; } to { opacity: 1; } }
@media (max-width: 760px) {
  .trai-v5-observatory .trai-v5-shell[data-prestige="true"] .trai-v5-head {
    grid-template-columns: minmax(0,1fr) auto;
    gap: .45rem; padding: .55rem .8rem;
  }
  .trai-v5-observatory .trai-v5-shell[data-prestige="true"] .trai-v5-head__kicker { letter-spacing: .1em; }
  .trai-v5-observatory .trai-v5-shell[data-prestige="true"] .trai-v5-body {
    display: flex; flex-direction: column; justify-content: flex-start;
  }
  .trai-v5-observatory .trai-v5-stage { display: contents; }
  .trai-v5-observatory .trai-v5-viewport { order: -3; min-height: clamp(11rem, 36vh, 22rem); }
  .trai-v5-observatory .trai-v5-index {
    order: -2; border-inline-end: 0; border-top: 1px solid #b8926052; padding: .65rem .8rem;
  }
  .trai-v5-observatory .trai-v5-index > p { margin-bottom: .25rem; }
  .trai-v5-observatory .trai-v5-index-controls {
    display: flex; align-items: center; justify-content: space-between;
    color: #e9d2ac; font: 550 .72rem/1.35 system-ui, sans-serif;
  }
  .trai-v5-observatory .trai-v5-index-controls button {
    min-width: 44px; min-height: 44px; background: transparent;
    border: 1px solid #b8926073; color: #f2dfc0; cursor: pointer;
  }
  .trai-v5-observatory .trai-v5-shell[data-prestige="true"] .trai-v5-worlds {
    display: flex; flex-direction: row; column-gap: .65rem; overflow-x: auto;
    overscroll-behavior-inline: contain; scroll-snap-type: x mandatory;
    scrollbar-color: #b89260 #091219; padding: .25rem .2rem .4rem;
  }
  .trai-v5-observatory .trai-v5-shell[data-prestige="true"] .trai-v5-world {
    flex: 0 0 calc((100% - .65rem) / 2); scroll-snap-align: start;
  }
  .trai-v5-observatory .trai-v5-shell[data-prestige="true"] .trai-v5-detail { order: -1; }
}
@media (prefers-reduced-motion: reduce) {
  .trai-v5-observatory .trai-v5-stage svg[data-portal-scene] { animation: none; }
}

`;

  CSS += `
/* A centered viewing chamber. The dock never shares the artwork's axis. */
.trai-v5-observatory .trai-v5-shell[data-prestige="true"] .trai-v5-body { display:flex; flex-direction:column; flex:1 0 auto; align-items:center; gap:1rem; padding:clamp(.75rem,2vw,2rem) min(4vw,3rem); }
.trai-v5-observatory .trai-v5-stage { display:flex; flex-direction:column; width:min(100%, 72rem); align-items:center; background:transparent; }
.trai-v5-observatory .trai-v5-viewport { width:min(100%, 96dvh, 70rem); aspect-ratio:16/9; min-height:0; border:1px solid #92784d82; background:#070d12; overflow:hidden; }
.trai-v5-observatory .trai-v5-viewport .trai-v5-environment { object-fit:contain; background:#070d12; }
.trai-v5-observatory .trai-v5-viewport[data-photo="true"] svg[data-portal-scene] { visibility:hidden; }
.trai-v5-observatory .trai-v5-shell[data-prestige="true"] .trai-v5-detail { order:0; position:static; min-height:0; min-width:0; width:100%; padding:.65rem .6rem; background:transparent; border:0; box-shadow:none; text-align:center; }
.trai-v5-observatory .trai-v5-shell[data-prestige="true"] .trai-v5-detail h3 { margin:.12rem 0 .35rem; }
.trai-v5-observatory .trai-v5-shell[data-prestige="true"] .trai-v5-detail__role { margin-top:.1rem; }
.trai-v5-observatory .trai-v5-current-note { margin:.4rem auto 0; padding:0; border:0; background:none; }
.trai-v5-observatory .trai-v5-detail__thesis { max-width:45rem; margin:.35rem auto; }
.trai-v5-observatory .trai-v5-plate-credit { position:static; display:block; margin:.45rem auto 0; padding:0 .4rem; text-align:center; font-size:.65rem; }
.trai-v5-observatory .trai-v5-plate-credit[hidden] { display:none; }
.trai-v5-observatory .trai-v5-index { order:0; position:relative; z-index:2; width:min(100%,70rem); min-width:0; padding:.5rem 0 0; background:transparent; border:0; border-top:1px solid #92784d82; text-align:center; }
.trai-v5-observatory .trai-v5-index > p { margin:0 0 .35rem; }
.trai-v5-observatory .trai-v5-shell[data-prestige="true"] .trai-v5-worlds { display:flex; flex-direction:row; flex-wrap:wrap; justify-content:center; padding:2px; overflow:visible; gap:.25rem; }
.trai-v5-observatory .trai-v5-shell[data-prestige="true"] .trai-v5-world,
.trai-v5-observatory .trai-v5-shell[data-prestige="true"] .trai-v5-world:is(:hover,[data-selected="true"]) { flex:0 0 auto; width:auto; min-height:44px; border:1px solid #92784d52; padding:.25rem .52rem; gap:.3rem; text-align:start; }
.trai-v5-observatory .trai-v5-shell[data-prestige="true"] .trai-v5-world__index { min-width:0; }
.trai-v5-observatory .trai-v5-atlas-target { position:absolute; z-index:3; left:var(--mx); top:var(--my); transform:translate(-50%,-50%); width:max(44px,8.6%); aspect-ratio:1; border-radius:50%; border:1px solid #fff1c361; background:transparent; color:#fff4d6; cursor:pointer; touch-action:manipulation; }
.trai-v5-observatory .trai-v5-atlas-target::after { content:"+"; position:absolute; right:0; bottom:0; width:1.15rem; height:1.15rem; border:1px solid #d5b784; border-radius:50%; background:#081016; display:grid; place-items:center; font:700 .9rem/1 system-ui,sans-serif; }
.trai-v5-observatory .trai-v5-atlas-target:is(:hover,:focus-visible) { outline:2px solid #fff0bd; outline-offset:2px; background:#fff0bd19; }
@media(max-width:760px) {
  .trai-v5-observatory .trai-v5-stage { display:flex; }
  .trai-v5-observatory .trai-v5-viewport { min-height:0; }
  .trai-v5-observatory .trai-v5-shell[data-prestige="true"] .trai-v5-worlds { flex-wrap:nowrap; justify-content:flex-start; overflow:auto; }
}
`;

  CSS += `
.trai-v5-companions { box-sizing:border-box; width:min(100%,70rem); min-width:0; padding:.55rem 0 0; border-top:1px solid #92784d58; text-align:center; }
.trai-v5-companions p { margin:0 0 .25rem; text-transform:uppercase; letter-spacing:.14em; color:#e2c897; font:600 .64rem/1.3 system-ui,sans-serif; }
.trai-v5-companions ul { display:flex; flex-wrap:wrap; justify-content:center; gap:.25rem .55rem; padding:0; margin:0; list-style:none; }
.trai-v5-companions li { max-width:100%; min-width:0; }
.trai-v5-companions a { box-sizing:border-box; display:inline-flex; align-items:center; max-width:100%; min-height:44px; padding:.2rem .55rem; color:#f2deba; font:600 .8rem/1.25 system-ui,sans-serif; text-decoration:underline; text-underline-offset:.2em; overflow-wrap:anywhere; }
.trai-v5-companions a:focus-visible { outline:2px solid #ffdfaa; outline-offset:2px; border-radius:2px; }
`;

  function injectCss() {
    if (document.getElementById("trai-organism-v5-css")) return;
    var style = document.createElement("style");
    style.id = "trai-organism-v5-css";
    style.textContent = CSS;
    document.head.appendChild(style);
  }

  function isLegacyHost(hostname) {
    var host = String(hostname || "").toLowerCase();
    return host === legacyHost || host.endsWith("." + legacyHost);
  }

  function normalizedPath(pathname) {
    var path = String(pathname || "/").replace(/\/+$/, "");
    return path || "/";
  }

  function matchWorldUrl(input) {
    var url;
    try {
      url = input instanceof URL ? input : new URL(input, window.location.href);
    } catch {
      return null;
    }

    if (isLegacyHost(url.hostname)) {
      return state.worlds.get("peoples") || null;
    }

    var worlds = Array.from(state.worlds.values());
    for (var i = 0; i < worlds.length; i += 1) {
      var world = worlds[i];
      if (!world.url) continue;
      try {
        var canonical = new URL(world.url);
        if (canonical.origin !== url.origin) continue;

        var canonicalPath = normalizedPath(canonical.pathname);
        var candidatePath = normalizedPath(url.pathname);

        if (
          canonicalPath === "/" ||
          candidatePath === canonicalPath ||
          candidatePath.startsWith(canonicalPath + "/")
        ) {
          return world;
        }
      } catch {
        continue;
      }
    }

    return null;
  }

  function updateAnchor(anchor) {
    if (!(anchor instanceof HTMLAnchorElement)) return;
    if (isEstateCompanionAnchor(anchor)) return;

    var raw = anchor.getAttribute("href");
    if (!raw) return;

    var url;
    try {
      url = new URL(raw, window.location.href);
    } catch {
      anchor.removeAttribute("href");
      anchor.setAttribute("aria-disabled", "true");
      return;
    }

    var protocol = url.protocol.toLowerCase();
    if (protocol === "mailto:" || protocol === "tel:") {
      return;
    }
    if (protocol !== "http:" && protocol !== "https:") {
      anchor.removeAttribute("href");
      anchor.setAttribute("aria-disabled", "true");
      return;
    }

    if (isLegacyHost(url.hostname)) {
      var peoples = state.worlds.get("peoples");
      if (peoples && peoples.url) {
        anchor.href = peoples.url;
        anchor.dataset.traiWorld = "peoples";
        anchor.dataset.traiLegacyRewritten = "true";
      }
      return;
    }

    var world = matchWorldUrl(url);
    if (world) {
      anchor.dataset.traiWorld = world.id;
      if (world.url && world.id !== SELF) {
        var canonical = new URL(world.url);
        if (
          normalizedPath(url.pathname) === normalizedPath(canonical.pathname) &&
          !url.search &&
          !url.hash
        ) {
          anchor.href = world.url;
        }
      }
    }
  }

  function rewriteAnchors(root) {
    if (!root || !root.querySelectorAll) return;
    if (root instanceof HTMLAnchorElement) updateAnchor(root);
    root.querySelectorAll("a[href]").forEach(updateAnchor);
  }

  function preconnectWorlds() {
    var origins = new Set();
    state.worlds.forEach(function (world) {
      if (!world.url || world.id === SELF) return;
      try {
        origins.add(new URL(world.url).origin);
      } catch {
        return;
      }
    });

    origins.forEach(function (origin) {
      if (document.head.querySelector('link[data-trai-v5-preconnect="' + window.CSS.escape(origin) + '"]')) return;
      var link = document.createElement("link");
      link.rel = "preconnect";
      link.href = origin;
      link.crossOrigin = "anonymous";
      link.dataset.traiV5Preconnect = origin;
      document.head.appendChild(link);
    });
  }

  function setCurrentTheme() {
    if (!state.current) return;
    document.documentElement.style.setProperty(
      "--trai-v5-current",
      state.current.accent || "#d6a33a"
    );
    document.documentElement.style.setProperty(
      "--trai-v5-focus",
      state.current.secondary || "#f1ca72"
    );
  }

  function worldButton(world, index) {
    var button = document.createElement("button");
    button.type = "button";
    button.className = "trai-v5-world";
    button.dataset.worldId = world.id;
    button.dataset.current = String(world.id === SELF);
    button.style.setProperty("--world-accent", world.accent || "#d6a33a");
    button.innerHTML =
      '<span class="trai-v5-world__index">' +
      String(index + 1).padStart(2, "0") +
      (world.id === SELF ? " · CURRENT" : "") +
      "</span>" +
      "<strong>" +
      escapeHtml(world.name) +
      "</strong>" +
      "<span>" +
      escapeHtml(world.role || "") +
      "</span>";

    button.addEventListener("click", function () {
      selectWorld(world.id);
    });
    return button;
  }

  function escapeHtml(value) {
    return String(value == null ? "" : value)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#039;");
  }

  // Portal audio is page-local, optional and never part of route arrival.
  function mountPortalSound(shell) {
    var header = shell.querySelector(".trai-v5-head");
    if (!header) return;
    var strip = document.createElement("div");
    strip.className = "trai-v5-sound";
    strip.hidden = true;
    strip.innerHTML =
      '<button type="button" class="trai-v5-sound__toggle" aria-pressed="false">Portal sound <span aria-hidden="true">Off</span></button>' +
      '<button type="button" class="trai-v5-sound__preview" hidden>Preview arrival</button>' +
      '<span class="trai-v5-sound__status" role="status"></span>';
    header.after(strip);
    var toggle = strip.querySelector(".trai-v5-sound__toggle");
    var preview = strip.querySelector(".trai-v5-sound__preview");
    var status = strip.querySelector(".trai-v5-sound__status");
    function sync() {
      var enabled = Boolean(window.TRAIPortalSFX && window.TRAIPortalSFX.isEnabled());
      toggle.setAttribute("aria-pressed", String(enabled));
      toggle.querySelector("span").textContent = enabled ? "On" : "Off";
      preview.hidden = !enabled;
    }
    toggle.addEventListener("click", function (event) {
      var audio = window.TRAIPortalSFX;
      if (!audio || !event.isTrusted) return;
      status.textContent = "";
      if (audio.isEnabled()) {
        audio.mute();
        sync();
        return;
      }
      toggle.disabled = true;
      audio.enable(event).then(function (enabled) {
        if (!enabled) status.textContent = "Sound couldn’t start. Try again.";
      }).finally(function () {
        toggle.disabled = false;
        sync();
      });
    });
    preview.addEventListener("click", function (event) {
      var audio = window.TRAIPortalSFX;
      if (audio) audio.play(event, "arrival");
    });
    window.addEventListener("pageshow", sync);
    window.addEventListener("pagehide", function () {
      if (window.TRAIPortalSFX) window.TRAIPortalSFX.mute();
      sync();
    });

    // The tiny, first-party cue module loads only when someone opens the portal.
    shell.closest("dialog").addEventListener("trai:portal-open", function loadWhenOpened() {
      if (!script.src) return;
      if (!window.AudioContext && !window.webkitAudioContext) return;
      var asset = new URL("trai-portal-sfx-v1.js", script.src);
      if (asset.origin !== window.location.origin) return;
      shell.closest("dialog").removeEventListener("trai:portal-open", loadWhenOpened);
      if (window.TRAIPortalSFX) {
        strip.hidden = false;
        sync();
        return;
      }
      var module = document.createElement("script");
      module.src = asset.href;
      module.addEventListener("load", function () {
        if (!window.TRAIPortalSFX) return;
        strip.hidden = false;
        sync();
      }, { once: true });
      document.head.appendChild(module);
    });
  }

  // Authored SVG silhouettes are spatial cues, not depictions of built sites.
  function observatoryScene(id) {
    var art = {
      techbridge:
        '<path d="M219 471H981M295 481V251h37v230m536 0V251h37v230M314 271q277 264 573 0M164 399q82-25 150-129m573 0q74 104 149 128" stroke-width="10"/>' +
        '<path d="M357 311v160m56-123v123m61-93v93m62-79v79m63-60v60m63-72v72m61-81v81m63-109v109m59-149v149M232 487l-128 65m875-65 132 65" stroke-width="3"/>' +
        '<path d="M136 529q250-28 464 4t474-4m-963 38q252-27 483 6t472-8" opacity=".45"/>',
      melanina:
        '<path d="M235 284c113-10 258 14 338-25l36 22 44-36 308 37-75 158-190-11-68 83-79-36-202-31z" fill="url(#obs-metal)" stroke-width="5"/>' +
        '<path d="M248 310c137-29 230 30 325-21l36 22 45-35 282 35m-670 20c123-28 213 27 302-20l37 23 51-37 264 36m-619 54 236 18 54 32 55-47 236 12" stroke-width="3"/>' +
        '<path d="M551 448l54-94 53 94h-79m-15 8h92" stroke-width="8"/>',
      mela:
        '<path d="M550 278h98l305 264H247z" fill="url(#obs-metal)" stroke-width="5"/><path d="M600 293v23m0 18v30m0 20v40m0 24v69M558 284 318 538m324-254 236 254" stroke-width="5"/>' +
        '<path d="M196 449h88v-98h83v-36h87v68h34m223 0h41V312h93v38h87v102h80M350 445q78-62 137-73m227 0q77 12 133 73" stroke-width="4"/>',
      tamerian:
        '<path d="M306 429l95-150 74-37 79 157-112 103zM466 464l111-239 92-23 96 170-61 133zM722 429l79-162 69 14 91 91-103 135z" fill="url(#obs-metal)" stroke-width="5"/>' +
        '<path d="M400 279l43 223m18-260-23 160 116-3m22-174 63 181 65 99m-35-303-30 204 126-35m36-104 48 160 109-55m-208-3 101 58 5 81M239 515h736" stroke-width="3"/>',
      bluegold:
        '<path d="M388 233h424l-44 261q-168 60-336 0z" fill="url(#obs-metal)" stroke-width="5"/><ellipse cx="600" cy="233" rx="212" ry="31" stroke-width="4"/><path d="M413 355q92-63 189-13t184 5M417 371q107-55 172-12t193 8" stroke-width="6"/>' +
        '<path d="M462 338l20 150m257-152-21 151m-128-211q-64 36-92 90m150-102q-14 47-50 81m97-69q-1 39-40 70" stroke-width="3"/>',
      califia:
        '<path d="M379 408l-37-145 132 71 126-149 126 149 132-71-38 145-38 71H418z" fill="url(#obs-metal)" stroke-width="7"/><path d="M392 429q208-91 417 0M421 479l45-72m314 72-47-72M474 335l37 70 89-58 89 58 37-70m-126-150v162" stroke-width="4"/>' +
        '<path d="M600 293l35 49-35 49-35-49zM485 446l34-22 34 22-34 19zm163 0 34-22 34 22-34 19z" fill="url(#obs-metal)" stroke-width="4"/>',
      peoples:
        '<path d="M323 472V262l111 31 166 109 166-109 111-31v210l-113 23-164 31-164-31z" fill="url(#obs-metal)" stroke-width="5"/><path d="M600 402v124M342 291q130 13 239 131m-222-102q132 19 222 117m-228-88q133 18 228 103m278-161q-130 13-239 131m222-102q-132 19-222 117m228-88q-133 18-228 103" stroke-width="3"/>',
      foundation:
        '<path d="M352 492V347l248-148 248 148v145zM406 491V381l194-117 194 117v111M600 199v66m-248 82 53 34m443-34-54 34" fill="url(#obs-metal)" stroke-width="5"/><path d="M599 487v-92m0 53q-60-3-73-55 49 7 73 55zm0-9q61-12 73-66-51 12-73 66zM415 508h370" stroke-width="4"/>',
      trai:
        '<path d="M454 280l146-83 146 83v170l-146 83-146-83zM493 301l107-60 107 60v129l-107 61-107-61zM600 241v249m-106-59 212-130m-212 0 212 130" fill="url(#obs-metal)" stroke-width="5"/><circle cx="600" cy="366" r="64" stroke-width="4"/>',
    };
    var silhouette = Object.prototype.hasOwnProperty.call(art, id) ? art[id] : art.trai;
    return '<svg viewBox="0 0 1200 640" preserveAspectRatio="xMidYMid slice" aria-hidden="true" data-portal-scene="' + escapeHtml(id) + '">' +
      '<defs><radialGradient id="obs-light" cx="50%" cy="43%" r="62%"><stop stop-color="currentColor" stop-opacity=".41"/><stop offset=".56" stop-color="currentColor" stop-opacity=".09"/><stop offset="1" stop-color="#080e14"/></radialGradient>' +
      '<linearGradient id="obs-metal" x2="0" y2="1"><stop stop-color="currentColor" stop-opacity=".22"/><stop offset="1" stop-color="#090e13"/></linearGradient>' +
      '<linearGradient id="obs-edge" x2="0" y2="1"><stop stop-color="#e6d1a8"/><stop offset=".34" stop-color="currentColor"/><stop offset="1" stop-color="#5e4937"/></linearGradient>' +
      '<radialGradient id="obs-shadow"><stop stop-color="#10171c" stop-opacity="0"/><stop offset="1" stop-color="#050a0e" stop-opacity=".87"/></radialGradient></defs>' +
      '<rect width="1200" height="640" fill="#081016"/><rect width="1200" height="640" fill="url(#obs-light)"/>' +
      '<g fill="none" stroke="currentColor" stroke-opacity=".19"><path d="M0 504h1200M0 534h1200M0 576h1200M0 625h1200M600 473 10 640m590-167L202 640m398-167L385 640m215-167L520 640m80-167L680 640m-80-167L815 640m-215-167L998 640m-398-167L1190 640"/>' +
      '<path d="M0 26l281 143m919-143L919 169M0 108l248 115m952-115L952 223M22 0v537m1156-537v537M80 0v510m1040-510v510M147 0v486m906-486v486" stroke-width="2"/></g>' +
      '<g fill="none" stroke="url(#obs-edge)"><path d="M172 500V308a428 428 0 0 1 856 0v192" stroke-width="2" opacity=".38"/>' +
      '<path d="M212 501V317a388 388 0 0 1 776 0v184" stroke-width="15" opacity=".55"/><path d="M228 500V327a372 372 0 0 1 744 0v173" stroke-width="3"/>' +
      '<path d="M251 498V339a349 349 0 0 1 698 0v159" stroke-width="4" opacity=".54"/><path d="M280 496V344a320 320 0 0 1 640 0v152" opacity=".36"/>' +
      '<path d="M278 501l-37 23m681-23 37 23M186 506h828M306 578h588"/><path d="M594 68h12m-6-6v12M198 497h31m742 0h31" stroke-width="5"/></g>' +
      '<g fill="none" stroke="currentColor" stroke-opacity=".25"><circle cx="600" cy="300" r="230" stroke-dasharray="2 15"/><path d="M600 106v31m0 291v44M351 303h49m400 0h49"/></g>' +
      '<g class="trai-v5-engraving" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round">' + silhouette + '</g>' +
      '<g fill="currentColor"><circle cx="600" cy="69" r="4"/><circle cx="229" cy="506" r="3"/><circle cx="971" cy="506" r="3"/></g>' +
      '<rect width="1200" height="640" fill="url(#obs-shadow)" opacity=".5" pointer-events="none"/></svg>';
  }

  function observatoryPlate(id) {
    var photos = {
      tamerian: ["quartz", "Quartz crystal photograph · illustrative, not a Tamerian specimen", "50% 53%"],
      bluegold: ["saffron", "Saffron photograph · ingredient reference, not a Blue-Gold product", "53% 48%"],
      califia: ["board", "Motherboard photograph · illustrative, not QC infrastructure", "55% 48%"],
      mela: ["mobility", "Traffic photograph · illustrative, not a Mela Nation operation", "50% 57%"],
      peoples: ["study", "Reading room photograph · atmosphere, not the founder’s workplace", "55% 46%"],
      foundation: ["stacks", "Library photograph · atmosphere, not a Foundation site", "51% 47%"],
    };
    var base = new URL("https://heruahmose.github.io/trai-portfolio/");
    var entry = photos[id];
    if (entry) return {
      stem: new URL("photography/" + entry[0] + "-", base).href,
      widths: [960, 1920, 3840],
      caption: entry[1], focus: entry[2],
      credit: new URL("photography/credits.html#" + entry[0], base).href,
      creditLabel: "Photo credit",
    };
    if (id === "techbridge") return {
      stem: "https://techbridge-collective.org/photography/viaduct-",
      widths: [960, 1920],
      caption: "Linn Cove Viaduct · Adam Chivers, CC BY-SA 4.0 · not a TechBridge site",
      focus: "53% 52%", credit: "https://techbridge-collective.org/photography/credits.html#viaduct",
      creditLabel: "Photo credit",
    };
    if (id === "melanina") return {
      stem: new URL("studio/mill-jacket-observatory-", base).href,
      widths: [480, 960, 1672],
      original: new URL("studio/fashion.webp", base).href,
      caption: "Mill Jacket · collection concept",
      focus: "50% 50%",
      alt: "Concept artwork of a model in a dark geometric jacket beside a mill window.",
      sizes: "(max-width: 760px) 92vw, min(92vw, 96dvh, 1120px)",
      credit: "https://heruahmose.github.io/trai-portfolio/melanina/#blueprint-fashion",
      creditLabel: "Original design archive",
    };
    if (id === "trai") return {
      stem: new URL("media/cinematic/atlas-", base).href, widths: [768, 1440, 3840],
      caption: "Sovereignty Atlas · native 4K Blender concept render, not a measured system",
      focus: "50% 50%", credit: "https://heruahmose.github.io/trai-portfolio/#atlas-render",
      creditLabel: "Atlas source",
    };
    return null;
  }

  function revealObservatoryPlate() {
    if (!state.dialog || !state.dialog.open || !state.selected) return;
    var world = state.selected;
    var viewport = state.dialog.querySelector(".trai-v5-viewport");
    var plate = observatoryPlate(world.id);
    if (!plate || viewport.querySelector(".trai-v5-environment")) return;
    var image = document.createElement("img");
    image.className = "trai-v5-environment";
    image.alt = plate.alt || "";
    image.loading = "lazy";
    image.decoding = "async";
    image.referrerPolicy = "no-referrer";
    image.style.setProperty("--obs-photo-focus", plate.focus);
    image.addEventListener("load", function () {
      if (state.selected !== world || !viewport.contains(image)) return;
      image.decode().then(function () {
        if (state.selected !== world || !viewport.contains(image) || !image.naturalWidth) return;
        viewport.dataset.photo = "true";
        if (world.id === "trai") mountAtlasTargets(viewport);
        var label = state.dialog.querySelector(".trai-v5-plate-credit");
        if (label) label.hidden = false;
      }).catch(function () {
        // The engraved, source-independent SVG remains the full view.
      });
    }, { once: true });
    image.sizes = plate.sizes || "(max-width: 760px) 100vw, (min-width: 1700px) calc(100vw - 22rem), 80vw";
    image.srcset = plate.widths.map(function (w) {
      var asset = plate.original && w === plate.widths[plate.widths.length - 1]
        ? plate.original : plate.stem + w + ".webp";
      return asset + " " + w + "w";
    }).join(", ");
    image.src = plate.stem + plate.widths[0] + ".webp";
    viewport.prepend(image);
  }

  function mountAtlasTargets(viewport) {
    [
      ["tamerian", 50.5, 19.2], ["bluegold", 26.3, 29.3],
      ["califia", 20, 53.6], ["mela", 36.2, 74.2],
      ["melanina", 62.9, 75.5], ["techbridge", 79.8, 55.9],
      ["foundation", 74.2, 31.2]
    ].forEach(function (stop) {
      var world = state.worlds.get(stop[0]);
      if (!world) return;
      var button = document.createElement("button");
      button.type = "button";
      button.className = "trai-v5-atlas-target";
      button.dataset.atlasWorld = world.id;
      button.style.setProperty("--mx", stop[1] + "%");
      button.style.setProperty("--my", stop[2] + "%");
      button.setAttribute("aria-label", "Select " + world.name);
      button.title = world.name;
      button.addEventListener("click", function () {
        selectWorld(world.id);
        var next = state.dialog.querySelector(world.id === SELF ? '[data-world-id="' + world.id + '"]' : ".trai-v5-enter");
        if (!next) next = state.dialog.querySelector('[data-world-id="trai"]');
        if (next) next.focus({ preventScroll: true });
      });
      viewport.appendChild(button);
    });
  }

  function alignWorldIndex() {
    if (!state.dialog.open || !matchMedia("(max-width: 760px)").matches) return;
    var list = state.dialog.querySelector(".trai-v5-worlds");
    var selected = list.querySelector('[aria-pressed="true"]');
    if (!selected) return;
    list.scrollTo({ left: list.scrollLeft + selected.getBoundingClientRect().left -
      list.getBoundingClientRect().left - 3, behavior: "instant" });
  }

  // Estate companion contract: public chapter links, never new transport IDs.
  var ESTATE_COMPANION_REVISION = "TRAI-public-connectivity-r01";
  var ESTATE_COMPANION_SHA256 = "9a0696f9220419d2a2fa313a4dad9b1c8092a495292f66fc340f0e539ab497c3";
  var ESTATE_COMPANION_FALLBACK = [{"id":"nu-ta-meri","label":"Nu Ta Meri · Meridian arrival","url":"https://heruahmose.github.io/trai-portfolio/nu-ta-meri/#meridian-arrival"},{"id":"trai-coin","label":"TRAI Coin · Decision ledger","url":"https://heruahmose.github.io/trai-portfolio/trai-coin/#decision-ledger"},{"id":"aether-public-lab","label":"Aether Genesis · Public resonance lab","url":"https://heruahmose.github.io/trai-portfolio/research/#aether-resonance-lab"},{"id":"living-blueprint","label":"The Living Blueprint · Venture directory","url":"https://heruahmose.github.io/trai-portfolio/studio/index.html#ventures"}];

  function getEstateCompanions(manifest) {
    var items = manifest && manifest.companions;
    // Mixed-version / invalid registry cannot supply arbitrary navigation.
    // A baked-in exact public allowlist keeps the native links available.
    if (manifest && manifest.registryRevision === ESTATE_COMPANION_REVISION &&
        manifest.registrySha256 === ESTATE_COMPANION_SHA256 &&
        Array.isArray(items) && items.length === ESTATE_COMPANION_FALLBACK.length &&
        items.every(function (item, i) {
          var expected = ESTATE_COMPANION_FALLBACK[i];
          return item && item.id === expected.id && item.label === expected.label && item.url === expected.url;
        })) return items.map(function (item) { return { id:item.id, label:item.label, url:item.url }; });
    return ESTATE_COMPANION_FALLBACK.map(function (item) { return { id:item.id, label:item.label, url:item.url }; });
  }

  function isEstateCompanionAnchor(anchor) {
    return !!(anchor && anchor.dataset && anchor.dataset.traiEstateStop === "true" &&
      anchor.closest(".trai-v5-companions") &&
      ESTATE_COMPANION_FALLBACK.some(function (item) {
        return anchor.getAttribute("href") === item.url && anchor.dataset.traiEstateId === item.id;
      }));
  }

  function mountEstateCompanions(index) {
    if (!index) return;
    var nav = document.createElement("nav");
    nav.className = "trai-v5-companions";
    nav.setAttribute("aria-label", "Within the TRAI estate");
    var heading = document.createElement("p");
    heading.textContent = "Within the estate";
    var list = document.createElement("ul");
    getEstateCompanions(state.manifest).forEach(function (item) {
      var row = document.createElement("li");
      var link = document.createElement("a");
      link.href = item.url;
      link.textContent = item.label;
      link.dataset.traiEstateStop = "true";
      link.dataset.traiEstateId = item.id;
      // Deliberately native: exact deep path and fragment, no transport envelope.
      row.appendChild(link);
      list.appendChild(row);
    });
    nav.appendChild(heading);
    nav.appendChild(list);
    index.insertAdjacentElement("afterend", nav);
  }

  function buildPortal() {
    var dialog = document.createElement("dialog");
    dialog.className = "trai-v5-dialog trai-v5-observatory";
    dialog.setAttribute("aria-labelledby", "trai-v5-title");

    var shell = document.createElement("div");
    shell.className = "trai-v5-shell";
    shell.dataset.prestige = "true"; // CSS compatibility only; preserve QC logic.
    shell.innerHTML =
      "<header class=\"trai-v5-head\">" +
      "<div>" +
      "<div class=\"trai-v5-head__kicker\">WORLD PORTAL / THE LIVING BLUEPRINT</div>" +
      "<h2 id=\"trai-v5-title\">The Observatory</h2>" +
      "</div>" +
      "<button class=\"trai-v5-enter\" type=\"button\" hidden></button>" +
      "<button class=\"trai-v5-close\" type=\"button\" aria-label=\"Close world portal\">✕</button>" +
      "</header>" +
      "<div class=\"trai-v5-body\">" +
      "<div class=\"trai-v5-stage\"><div class=\"trai-v5-viewport\"></div></div>" +
      "<nav class=\"trai-v5-index\" aria-label=\"World index\"><p>CONNECTED WORLDS</p>" +
      "<div class=\"trai-v5-index-controls\"><button type=\"button\" data-index-step=\"-1\" aria-label=\"Previous world\">←</button>" +
      "<span>Swipe to browse or use arrows</span><button type=\"button\" data-index-step=\"1\" aria-label=\"Next world\">→</button></div>" +
      "<div class=\"trai-v5-worlds\"></div></nav>" +
      "<section class=\"trai-v5-detail\" aria-live=\"polite\"></section>" +
      "</div>";

    dialog.appendChild(shell);
    mountEstateCompanions(shell.querySelector(".trai-v5-index"));
    mountPortalSound(shell);
    document.body.appendChild(dialog);

    shell
      .querySelector(".trai-v5-close")
      .addEventListener("click", closePortal);

    dialog.addEventListener("click", function (event) {
      if (event.target === dialog) closePortal();
    });

    dialog.addEventListener("close", function () {
      document.body.style.removeProperty("overflow");
      if (state.previousFocus && document.contains(state.previousFocus)) {
        state.previousFocus.focus({ preventScroll: true });
      }
      state.previousFocus = null;
    });

    var list = shell.querySelector(".trai-v5-worlds");
    state.manifest.worlds
      .filter(function (world) {
        return world.id !== SELF || world.id === "trai";
      })
      .forEach(function (world, index) {
        list.appendChild(worldButton(world, index));
      });

    state.dialog = dialog;
    shell.querySelectorAll("[data-index-step]").forEach(function (control) {
      control.addEventListener("click", function () {
        var choices = Array.from(list.querySelectorAll("[data-world-id]"));
        var index = choices.findIndex(function (item) { return item.dataset.worldId === state.selected.id; });
        var next = (index + Number(control.dataset.indexStep) + choices.length) % choices.length;
        selectWorld(choices[next].dataset.worldId);
      });
    });
    var enter = shell.querySelector(".trai-v5-enter");
    enter.addEventListener("click", function (event) {
      if (!dialog.open || !state.selected || state.selected.id === SELF || state.busy) return;
      // Immediate reduced-motion navigation does not hold the page for a cue.
      if (!reducedMotion && window.TRAIPortalSFX) window.TRAIPortalSFX.play(event, "departure");
      transitionToWorld(state.selected, enter);
    });
    var firstOtherWorld = state.manifest.worlds.find(function (world) {
      return world.id !== SELF;
    });
    selectWorld(firstOtherWorld ? firstOtherWorld.id : SELF);
  }

  function buildLauncher() {
    var button = document.createElement("button");
    button.type = "button";
    button.className = "trai-v5-launcher";
    button.dataset.traiSelf = SELF;
    button.setAttribute("aria-haspopup", "dialog");
    button.setAttribute("aria-label", "Open TRAI worlds");
    button.innerHTML =
      '<span class="trai-v5-launcher__glyph" aria-hidden="true"></span>' +
      '<span class="trai-v5-launcher__copy">' +
      '<span class="trai-v5-launcher__eyebrow">WORLD PORTAL</span>' +
      '<span class="trai-v5-launcher__world">Switch connected realm</span>' +
      "</span>";

    button.addEventListener("click", function () {
      var firstOtherWorld = state.manifest.worlds.find(function (world) {
        return world.id !== SELF;
      });
      openPortal(SELF === "trai" ? "trai" : (firstOtherWorld ? firstOtherWorld.id : SELF), button);
    });

    document.body.appendChild(button);
    state.launcher = button;
  }

  function selectWorld(id) {
    var world = state.worlds.get(id) || state.current;
    if (!world || !state.dialog) return;

    state.selected = world;

    state.dialog.querySelectorAll(".trai-v5-world").forEach(function (button) {
      button.dataset.selected = String(button.dataset.worldId === world.id);
      button.setAttribute("aria-pressed", button.dataset.selected);
    });

    var viewport = state.dialog.querySelector(".trai-v5-viewport");
    viewport.style.color = world.accent || "#d6a33a";
    delete viewport.dataset.photo;
    var oldCredit = state.dialog.querySelector(".trai-v5-plate-credit");
    if (oldCredit) oldCredit.remove();
    viewport.innerHTML = observatoryScene(world.id);

    var detail = state.dialog.querySelector(".trai-v5-detail");
    detail.style.setProperty("--detail-accent", world.accent || "#d6a33a");

    var isCurrent = world.id === SELF;
    var canEnter = !isCurrent && Boolean(world.url);
    var enter = state.dialog.querySelector(".trai-v5-enter");
    enter.style.setProperty("--trai-v5-selected", world.accent || "#d6a33a");
    enter.textContent = canEnter ? "Enter " + world.name : "";
    enter.hidden = !canEnter;
    var actions = isCurrent
      ? '<div class="trai-v5-current-note">You are already inside this world. Use its native navigation for deeper sections, or choose another world in the organism.</div>'
      : canEnter
        ? '<div class="trai-v5-actions"><a class="trai-v5-newtab" target="_blank" rel="noopener noreferrer">Open in new tab ↗</a></div>'
        : "";

    detail.innerHTML =
      '<div class="trai-v5-detail__role">' +
      escapeHtml(world.role || "TRAI world") +
      "</div>" +
      "<h3>" +
      escapeHtml(world.name) +
      "</h3>" +
      '<p class="trai-v5-detail__thesis">' +
      escapeHtml(world.thesis || "") +
      "</p>" +
      "<details>" +
      "<summary>Brief synopsis</summary>" +
      "<p>" +
      escapeHtml(world.synopsis || world.thesis || "") +
      "</p>" +
      "</details>" +
      actions;
    var plate = observatoryPlate(world.id);
    if (plate) {
      var credit = document.createElement("div");
      credit.className = "trai-v5-plate-credit";
      credit.hidden = true;
      if (world.id === "trai") credit.append("Select a medal · ");
      credit.append(plate.caption + " · ");
      var provenance = document.createElement("a");
      provenance.href = plate.credit;
      provenance.target = "_blank";
      provenance.rel = "noopener noreferrer";
      provenance.textContent = plate.creditLabel;
      credit.appendChild(provenance);
      viewport.insertAdjacentElement("afterend", credit);
    }
    revealObservatoryPlate();
    alignWorldIndex();

    if (canEnter) bindPortalNewTab(detail.querySelector(".trai-v5-newtab"), world);
  }

  function openPortal(id, source) {
    if (!state.dialog) return;
    state.previousFocus =
      source instanceof HTMLElement ? source : document.activeElement;
    selectWorld(id || SELF);

    if (!state.dialog.open) {
      document.body.style.overflow = "hidden";
      state.dialog.showModal();
      revealObservatoryPlate();
      alignWorldIndex();
      state.dialog.dispatchEvent(new Event("trai:portal-open"));
      state.dialog.querySelector(".trai-v5-shell").scrollTop = 0;
    }

    var preferred = state.dialog.querySelector(
      '[data-world-id="' + window.CSS.escape(id || SELF) + '"]'
    );
    if (preferred) preferred.focus({ preventScroll: true });
  }

  function closePortal() {
    if (state.dialog && state.dialog.open) state.dialog.close();
  }

  function geometryHtml(world) {
    var skin = world.skin || "orbit";

    if (skin === "lineage") {
      return (
        '<div class="trai-v5-lineage">' +
        Array.from({ length: 12 }, function (_, i) {
          return '<i style="--i:' + i + '"></i>';
        }).join("") +
        "</div>"
      );
    }

    if (skin === "phi") {
      var golden = Math.PI * (3 - Math.sqrt(5));
      var dots = [];
      var count = 78;
      for (var i = 0; i < count; i += 1) {
        var ratio = i / (count - 1);
        var radius = Math.sqrt(ratio) * 42;
        var angle = i * golden;
        var x = 50 + Math.cos(angle) * radius;
        var y = 50 + Math.sin(angle) * radius;
        var size = 2.4 + ratio * 7.6;
        var opacity = 0.24 + ratio * 0.7;
        dots.push(
          '<i style="--x:' +
            x.toFixed(2) +
            "%;--y:" +
            y.toFixed(2) +
            "%;--s:" +
            size.toFixed(2) +
            "px;--o:" +
            opacity.toFixed(2) +
            ";--n:" +
            i +
            '"></i>'
        );
      }
      return '<div class="trai-v5-phi">' + dots.join("") + "</div>";
    }

    if (skin === "crystal") {
      return '<div class="trai-v5-crystal"></div>';
    }

    if (skin === "command") {
      return '<div class="trai-v5-command"><div class="scan"></div></div>';
    }

    if (skin === "bridge") {
      return (
        '<div class="trai-v5-bridge" aria-hidden="true">' +
        '<svg viewBox="0 0 1000 420" role="presentation">' +
        '<path class="arch" d="M70 305 Q500 20 930 305"/>' +
        '<path class="deck" d="M55 307 H945"/>' +
        '<path class="support" d="M170 307 V222 M280 307 V150 M390 307 V102 M500 307 V86 M610 307 V102 M720 307 V150 M830 307 V222"/>' +
        '<circle cx="70" cy="305" r="5"/><circle cx="280" cy="150" r="5"/><circle cx="500" cy="86" r="6"/><circle cx="720" cy="150" r="5"/><circle cx="930" cy="305" r="5"/>' +
        "</svg>" +
        "</div>"
      );
    }

    return (
      '<div class="trai-v5-orbits">' +
      Array.from({ length: 5 }, function (_, i) {
        return '<i style="--i:' + i + '"></i>';
      }).join("") +
      "</div>"
    );
  }

  function sourceOrigin(source) {
    if (!(source instanceof Element)) return { x: 50, y: 50 };
    var rect = source.getBoundingClientRect();
    var x = ((rect.left + rect.width / 2) / window.innerWidth) * 100;
    var y = ((rect.top + rect.height / 2) / window.innerHeight) * 100;
    return {
      x: Math.max(0, Math.min(100, x)),
      y: Math.max(0, Math.min(100, y))
    };
  }

  function transitionNode(world, phase, fromWorld, source) {
    if (state.transitionNode) {
      state.transitionNode.remove();
      state.transitionNode = null;
    }

    var origin = sourceOrigin(source);
    var sourceWorld =
      fromWorld ||
      (phase === "departure" ? state.current : null) ||
      state.current ||
      world;
    var overlay = document.createElement("div");
    overlay.className = "trai-v5-transition";
    overlay.dataset.phase = phase;
    overlay.dataset.skin = world.skin || "orbit";
    overlay.dataset.sourceSkin = sourceWorld ? sourceWorld.skin || "orbit" : "orbit";
    overlay.style.setProperty("--accent", world.accent || "#d6a33a");
    overlay.style.setProperty("--secondary", world.secondary || "#5e86c9");
    overlay.style.setProperty("--trai-v5-origin-x", origin.x.toFixed(2) + "%");
    overlay.style.setProperty("--trai-v5-origin-y", origin.y.toFixed(2) + "%");

    overlay.style.opacity = "0";
    if (phase === "arrival") overlay.style.pointerEvents = "none";
    overlay.setAttribute("aria-hidden", "true");
    overlay.innerHTML =
      '<div class="trai-v5-transition__veil" aria-hidden="true"></div>' +
      '<div class="trai-v5-transition__field trai-v5-transition__field--source" aria-hidden="true">' +
      geometryHtml(sourceWorld || world) +
      "</div>" +
      '<div class="trai-v5-transition__field trai-v5-transition__field--destination" aria-hidden="true">' +
      geometryHtml(world) +
      "</div>" +
      '<div class="trai-v5-transition__axis" aria-hidden="true"></div>';
    document.body.appendChild(overlay);
    state.transitionNode = overlay;
    return overlay;
  }

  function animateFinite(node, keyframes, options) {
    var duration = Number(options && options.duration) || 0;
    var wait = duration + Number(options && options.delay || 0);

    if (!node || typeof node.animate !== "function") {
      return delay(wait);
    }

    try {
      var animation = node.animate(keyframes, options);
      return animation.finished.catch(function () {
        return undefined;
      });
    } catch {
      return delay(wait);
    }
  }

  function cancelPortalBeat() {
    if (state.transitionNode) state.transitionNode.remove();
    state.transitionNode = null;
    state.busy = false;
  }

  function playPortalBeat(overlay, arrival) {
    var duration = arrival ? 780 : 670;
    var ease = "cubic-bezier(.20,.72,.26,1)";
    var source = overlay.querySelector(".trai-v5-transition__field--source");
    var destination = overlay.querySelector(".trai-v5-transition__field--destination");
    var axis = overlay.querySelector(".trai-v5-transition__axis");
    var veil = overlay.querySelector(".trai-v5-transition__veil");
    var point = "var(--trai-v5-origin-x) var(--trai-v5-origin-y)";
    function track(node, frames) {
      return animateFinite(node, frames, { duration: duration, easing: ease, fill: "both" });
    }

    // Hold the same destination geometry across the cut, then let the page resolve.
    var match = { opacity: 0.66, clipPath: "circle(150% at 50% 50%)" };
    var axisMatch = { opacity: 0.68, transform: "translate(-50%,-50%) scaleX(1)" };
    var destinationMatch = { opacity: 1, transform: "scale(1)" };
    var veilMatch = { opacity: 0.56, transform: "scale(1)" };
    var cover = arrival
      ? [match, { opacity: 0.45, clipPath: match.clipPath, offset: 0.30 },
        { opacity: 0, clipPath: match.clipPath }]
      : [{ opacity: 0, clipPath: "circle(1% at " + point + ")" },
        { opacity: 0.62, clipPath: "circle(90% at 50% 50%)", offset: 0.54 }, match];
    var tracks = [
      track(overlay, cover),
      track(source, arrival
        ? [{ opacity: 0, transform: "scale(0.92)" }, { opacity: 0, transform: "scale(0.92)" }]
        : [{ opacity: 0.48, transform: "scale(1.10)" },
          { opacity: 0, transform: "scale(0.92)", offset: 0.68 },
          { opacity: 0, transform: "scale(0.92)" }]),
      track(destination, arrival
        ? [destinationMatch, { opacity: 0, transform: "scale(1.035)" }]
        : [{ opacity: 0, transform: "scale(0.70)" },
          { opacity: 0.82, transform: "scale(0.94)", offset: 0.59 }, destinationMatch]),
      track(veil, arrival
        ? [veilMatch, { opacity: 0, transform: "scale(1.045)" }]
        : [{ opacity: 0, transform: "scale(0.82)" }, veilMatch]),
      track(axis, arrival
        ? [axisMatch, { opacity: 0, transform: "translate(-50%,-50%) scaleX(1.03)" }]
        : [{ opacity: 0, transform: "translate(-50%,-50%) scaleX(0.28)" }, axisMatch]),
    ];
    var deadline;
    return Promise.race([
      Promise.allSettled(tracks),
      new Promise(function (resolve) { deadline = window.setTimeout(resolve, duration + 150); }),
    ]).finally(function () { window.clearTimeout(deadline); });
  }

  function canPlayPortalBeat() {
    return !reducedMotion && !document.hidden &&
      typeof Element.prototype.animate === "function";
  }

  // A restored page must not retain the cover or a pending departure callback.
  window.addEventListener("pagehide", cancelPortalBeat);
  window.addEventListener("pageshow", function (event) {
    if (event.persisted) cancelPortalBeat();
  });

  function protocolUrl(world) {
    var url = new URL(world.url);
    url.searchParams.set("trai_v", "5.2");
    url.searchParams.set("trai_from", SELF);
    url.searchParams.set("trai_to", world.id);
    url.searchParams.set("trai_tx", Date.now().toString(36));
    return url.href;
  }

  function bindPortalNewTab(link, world) {
    link.href = world.url;
    function refreshHandoff(event) {
      if (!event.isTrusted) return;
      // Keep native linking, keyboard, modifiers, and noopener. There is no
      // departure overlay or implied playback consent in the source tab.
      link.href = protocolUrl(world);
    }
    ["click", "auxclick", "contextmenu"].forEach(function (kind) {
      link.addEventListener(kind, refreshHandoff);
    });
  }

  async function transitionToWorld(world, source) {
    if (!world || !world.url || world.id === SELF || state.busy) return;
    state.busy = true;
    closePortal();
    var href = protocolUrl(world);

    if (!canPlayPortalBeat()) {
      window.location.assign(href);
      return;
    }

    var overlay = transitionNode(world, "departure", state.current, source);
    try {
      await playPortalBeat(overlay, false);
    } catch (error) {
      // Choreography is optional. A broken effect must not break navigation.
    }
    if (state.transitionNode === overlay) window.location.assign(href);
  }

  function cleanProtocolUrl(url) {
    ["trai_v", "trai_from", "trai_to", "trai_tx"].forEach(function (key) {
      url.searchParams.delete(key);
    });
    var clean =
      url.pathname +
      (url.searchParams.toString() ? "?" + url.searchParams.toString() : "") +
      url.hash;
    window.history.replaceState(window.history.state, "", clean);
  }

  async function maybeArrival() {
    releaseArrivalObservers();
    if (!pendingArrival || !state.current || !state.current.url) return;
    var url = new URL(window.location.href);
    var canonical = new URL(state.current.url);
    var params = url.searchParams;
    var keys = ["trai_v", "trai_from", "trai_to", "trai_tx"];
    if (url.origin !== canonical.origin ||
        normalizedPath(url.pathname) !== normalizedPath(canonical.pathname) ||
        !keys.every(function (key) { return params.getAll(key).length === 1; }) ||
        params.get("trai_v") !== "5.2" || params.get("trai_to") !== SELF) return;
    var fromId = params.get("trai_from");
    var fromWorld = fromId && fromId !== SELF ? state.worlds.get(fromId) : null;
    var transaction = params.get("trai_tx");
    if (!fromWorld || !/^[a-z0-9]{1,20}$/.test(transaction)) return;
    var age = Date.now() - Number.parseInt(transaction, 36);
    if (!Number.isFinite(age) || age < -5000 || age > 60000) return;

    cleanProtocolUrl(url);
    if (!canPlayPortalBeat() || arrivalInterrupted || url.hash ||
        performance.now() - arrivalStarted > 4200) return;

    var overlay = transitionNode(state.current, "arrival", fromWorld, null);

    try {
      await playPortalBeat(overlay, true);
    } finally {
      if (overlay === state.transitionNode) state.transitionNode = null;
      overlay.remove();
    }
  }

  function pulseInternal(source) {
    if (reducedMotion || !state.current) return null;
    var point = sourceOrigin(source);
    var pulse = document.createElement("div");
    pulse.className = "trai-v5-internal-pulse";
    pulse.style.setProperty("--accent", state.current.accent || "#d6a33a");
    pulse.style.setProperty("--trai-v5-x", point.x.toFixed(2) + "%");
    pulse.style.setProperty("--trai-v5-y", point.y.toFixed(2) + "%");
    document.body.appendChild(pulse);
    window.setTimeout(function () {
      pulse.remove();
    }, 820);
    return pulse;
  }

  async function transitionInternal(callback, options) {
    if (typeof callback !== "function") return;
    options = options || {};
    var source = options.source || null;

    if (reducedMotion) {
      callback();
      return;
    }

    pulseInternal(source);
    document.documentElement.dataset.traiV5Internal = "true";

    if (typeof document.startViewTransition === "function") {
      var transition = document.startViewTransition(function () {
        callback();
      });
      try {
        await transition.finished;
      } catch {
        callback();
      } finally {
        delete document.documentElement.dataset.traiV5Internal;
      }
      return;
    }

    var veil = document.createElement("div");
    veil.className = "trai-v5-internal-pulse";
    veil.style.setProperty("--accent", state.current ? state.current.accent || "#d6a33a" : "#d6a33a");
    veil.style.setProperty("--trai-v5-x", sourceOrigin(source).x.toFixed(2) + "%");
    veil.style.setProperty("--trai-v5-y", sourceOrigin(source).y.toFixed(2) + "%");
    document.body.appendChild(veil);
    await delay(160);
    callback();
    await delay(460);
    veil.remove();
    delete document.documentElement.dataset.traiV5Internal;
  }

  function routeChanged(path) {
    var next = String(path || window.location.pathname);
    if (next === state.routePath) return;
    state.routePath = next;
    pulseInternal(null);
  }

  function rememberInternalArrival() {
    try {
      window.sessionStorage.setItem(
        "trai:v5.3:internal-arrival",
        JSON.stringify({ world: SELF, at: Date.now() })
      );
    } catch {
      return;
    }
  }

  async function maybeInternalArrival() {
    var payload = null;
    try {
      payload = JSON.parse(
        window.sessionStorage.getItem("trai:v5.3:internal-arrival") || "null"
      );
      window.sessionStorage.removeItem("trai:v5.3:internal-arrival");
    } catch {
      payload = null;
    }

    if (
      !payload ||
      payload.world !== SELF ||
      Date.now() - Number(payload.at || 0) > 8000 ||
      reducedMotion
    ) {
      return;
    }

    var pulse = pulseInternal(null);
    if (pulse) {
      pulse.style.opacity = "1";
      await delay(720);
    }
  }

  async function staticInternalNavigation(url, source) {
    if (state.busy) return;
    state.busy = true;

    if (reducedMotion) {
      window.location.assign(url.href);
      return;
    }

    rememberInternalArrival();
    var pulse = pulseInternal(source);
    if (pulse) {
      await animateFinite(
        pulse,
        [
          { opacity: 0, transform: "scale(.96)" },
          { opacity: 1, transform: "scale(1.02)", offset: .48 },
          { opacity: .94, transform: "scale(1.06)" }
        ],
        { duration: 620, easing: "cubic-bezier(.16,1,.3,1)", fill: "forwards" }
      );
    } else {
      await delay(420);
    }
    window.location.assign(url.href);
  }

  function isPlainPrimaryClick(event) {
    return (
      event.button === 0 &&
      !event.metaKey &&
      !event.ctrlKey &&
      !event.shiftKey &&
      !event.altKey
    );
  }

  function gateNavigationEvent(event) {
    event.preventDefault();
    event.stopPropagation();
    if (typeof event.stopImmediatePropagation === "function") {
      event.stopImmediatePropagation();
    }
  }

  function onDocumentClick(event) {
    var anchor = event.target && event.target.closest
      ? event.target.closest("a[href]")
      : null;

    if (!anchor) {
      var trigger = event.target && event.target.closest
        ? event.target.closest("[data-trai-world]")
        : null;
      if (trigger && trigger.dataset.traiWorld) {
        var triggeredWorld = state.worlds.get(trigger.dataset.traiWorld);
        if (triggeredWorld && triggeredWorld.id !== SELF) {
          if (!isPlainPrimaryClick(event)) return;
          gateNavigationEvent(event);
          openPortal(triggeredWorld.id, trigger);
        }
      }
      return;
    }

    if (isEstateCompanionAnchor(anchor)) return;
    updateAnchor(anchor);

    var raw = anchor.getAttribute("href");
    if (!raw) return;

    var url;
    try {
      url = new URL(raw, window.location.href);
    } catch {
      return;
    }

    var world = matchWorldUrl(url);

    if (world && world.id !== SELF) {
      if (!isPlainPrimaryClick(event)) return;
      var canonical = new URL(world.url);
      if (
        url.protocol === "https:" &&
        !url.username &&
        !url.password &&
        url.origin === canonical.origin &&
        (normalizedPath(url.pathname) !== normalizedPath(canonical.pathname) ||
          url.search ||
          url.hash ||
          anchor.target.toLowerCase() === "_blank")
      ) return;
      gateNavigationEvent(event);
      openPortal(world.id, anchor);
      return;
    }

    if (
      url.origin === window.location.origin &&
      anchor.target !== "_blank" &&
      isPlainPrimaryClick(event)
    ) {
      if (STATIC_NAVIGATION && url.href !== window.location.href) {
        gateNavigationEvent(event);
        void staticInternalNavigation(url, anchor);
      } else {
        pulseInternal(anchor);
      }
    }
  }

  function delay(ms) {
    return new Promise(function (resolve) {
      window.setTimeout(resolve, ms);
    });
  }

  function observeAnchors() {
    var observer = new MutationObserver(function (records) {
      records.forEach(function (record) {
        record.addedNodes.forEach(function (node) {
          if (node.nodeType === Node.ELEMENT_NODE) {
            rewriteAnchors(node);
          }
        });
      });
    });
    observer.observe(document.documentElement, {
      subtree: true,
      childList: true
    });
  }

  function validateManifestIntegrity(manifest) {
    var seenIds = new Set();
    var seenNames = new Set();
    var seenUrls = new Set();

    manifest.worlds.forEach(function (world) {
      var id = String(world.id || "").trim();
      var name = String(world.name || "").trim();
      var url = String(world.url || "").trim();

      if (!id || !name || !url) {
        throw new Error("TRAI Organism world identity is incomplete.");
      }

      var normalizedId = id.toLowerCase();
      var normalizedName = name.toLowerCase();
      var normalizedUrl = new URL(url, window.location.href).href
        .replace(/[?#].*$/, "")
        .replace(/\/$/, "");

      if (seenIds.has(normalizedId)) {
        throw new Error("Duplicate TRAI Organism world id: " + id);
      }
      if (seenNames.has(normalizedName)) {
        throw new Error("Duplicate TRAI Organism world name: " + name);
      }
      if (seenUrls.has(normalizedUrl)) {
        throw new Error("Duplicate TRAI Organism world URL: " + url);
      }

      seenIds.add(normalizedId);
      seenNames.add(normalizedName);
      seenUrls.add(normalizedUrl);
    });
  }

  async function boot() {
    injectCss();

    var response = await fetch(manifestUrl, {
      cache: "no-store",
      credentials: "same-origin"
    });

    if (!response.ok) {
      throw new Error("TRAI Organism manifest failed: HTTP " + response.status);
    }

    var manifest = await response.json();
    if (!manifest || !Array.isArray(manifest.worlds)) {
      throw new Error("TRAI Organism manifest is invalid.");
    }

    validateManifestIntegrity(manifest);
    state.manifest = manifest;
    manifest.worlds.forEach(function (world) {
      state.worlds.set(world.id, world);
    });
    state.current = state.worlds.get(SELF) || null;

    if (!state.current) {
      throw new Error("TRAI Organism world is not registered: " + SELF);
    }

    setCurrentTheme();
    rewriteAnchors(document);
    buildPortal();
    buildLauncher();
    preconnectWorlds();
    observeAnchors();

    document.addEventListener("click", onDocumentClick, true);
    void maybeArrival();
    void maybeInternalArrival();

    window.TRAIOrganismV5 = {
      version: VERSION,
      world: SELF,
      manifest: manifest,
      open: function (id, source) {
        openPortal(id || SELF, source || null);
      },
      close: closePortal,
      navigate: function (id, source) {
        var world = state.worlds.get(id);
        if (world) void transitionToWorld(world, source || null);
      },
      transitionInternal: transitionInternal,
      routeChanged: routeChanged,
      rewriteAnchors: function () {
        rewriteAnchors(document);
      }
    };

    window.dispatchEvent(
      new CustomEvent("trai:organism-ready", {
        detail: {
          version: VERSION,
          world: SELF,
          manifest: manifest
        }
      })
    );
  }

  function start() {
    boot().catch(function (error) {
      console.error("[TRAI Organism v5.3]", error);
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start, { once: true });
  } else {
    start();
  }
})();

/* TRAI Organism v5.4 — silent holographic interaction field */
(function installTraiV54HolographicField() {
  if (window.__TRAI_ORGANISM_V54_HOLOGRAM__) return;
  window.__TRAI_ORGANISM_V54_HOLOGRAM__ = true;

  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const root = document.createElement("div");
  root.className = "trai-v54-hologram";
  root.setAttribute("aria-hidden", "true");
  root.innerHTML = `
    <div class="trai-v54-grid"></div>
    <div class="trai-v54-orbit trai-v54-orbit-a"></div>
    <div class="trai-v54-orbit trai-v54-orbit-b"></div>
    <div class="trai-v54-orbit trai-v54-orbit-c"></div>
    <div class="trai-v54-core"></div>
    <div class="trai-v54-beam"></div>
  `;

  const style = document.createElement("style");
  style.textContent = `
    .trai-v54-hologram{
      --v54-x:50vw;--v54-y:50vh;
      position:fixed;inset:0;z-index:2147482500;pointer-events:none;
      perspective:1100px;overflow:hidden;opacity:.42;
      mix-blend-mode:screen;
      transition:opacity .45s ease;
    }
    .trai-v54-grid{
      position:absolute;left:50%;top:50%;width:90vmax;height:90vmax;
      transform:translate(-50%,-50%) rotateX(68deg) translateZ(-180px);
      background:
        linear-gradient(rgba(80,220,255,.08) 1px,transparent 1px),
        linear-gradient(90deg,rgba(255,196,72,.07) 1px,transparent 1px);
      background-size:42px 42px;
      mask-image:radial-gradient(circle at center,black 0 24%,transparent 72%);
      animation:v54-grid-drift 18s linear infinite;
    }
    .trai-v54-orbit{
      position:absolute;left:var(--v54-x);top:var(--v54-y);
      border:1px solid rgba(103,232,249,.28);border-radius:50%;
      transform-style:preserve-3d;
      box-shadow:0 0 34px rgba(34,211,238,.12),inset 0 0 34px rgba(255,194,70,.05);
      transition:left .14s linear,top .14s linear;
    }
    .trai-v54-orbit-a{width:270px;height:270px;margin:-135px;animation:v54-orbit-a 11s linear infinite}
    .trai-v54-orbit-b{width:390px;height:190px;margin:-95px -195px;animation:v54-orbit-b 14s linear infinite}
    .trai-v54-orbit-c{width:180px;height:470px;margin:-235px -90px;border-color:rgba(255,190,70,.2);animation:v54-orbit-c 17s linear infinite}
    .trai-v54-core{
      position:absolute;left:var(--v54-x);top:var(--v54-y);width:12px;height:12px;margin:-6px;
      border-radius:50%;background:rgba(218,248,255,.95);
      box-shadow:0 0 14px #fff,0 0 34px rgba(34,211,238,.85),0 0 70px rgba(255,184,56,.45);
      transition:left .12s linear,top .12s linear,transform .28s ease;
    }
    .trai-v54-beam{
      position:absolute;left:var(--v54-x);top:0;width:1px;height:100%;
      background:linear-gradient(transparent,rgba(103,232,249,.13),rgba(255,193,65,.16),transparent);
      transform:translateX(-.5px);transition:left .12s linear;
    }
    .trai-v54-hologram[data-pulse="true"] .trai-v54-core{transform:scale(3.6)}
    .trai-v54-hologram[data-pulse="true"]{opacity:.78}
    @keyframes v54-grid-drift{to{transform:translate(-50%,-50%) rotateX(68deg) rotateZ(360deg) translateZ(-180px)}}
    @keyframes v54-orbit-a{to{transform:rotateX(72deg) rotateZ(360deg)}}
    @keyframes v54-orbit-b{from{transform:rotateY(66deg) rotateZ(0)}to{transform:rotateY(66deg) rotateZ(-360deg)}}
    @keyframes v54-orbit-c{from{transform:rotateX(18deg) rotateY(72deg) rotateZ(0)}to{transform:rotateX(18deg) rotateY(72deg) rotateZ(360deg)}}
    @media (prefers-reduced-motion:reduce){
      .trai-v54-grid,.trai-v54-orbit{animation:none!important}
      .trai-v54-hologram{opacity:.18}
    }
  `;

  document.head.appendChild(style);
  document.body.appendChild(root);

  if (!reduceMotion) {
    window.addEventListener("pointermove", (event) => {
      root.style.setProperty("--v54-x", `${event.clientX}px`);
      root.style.setProperty("--v54-y", `${event.clientY}px`);
    }, { passive: true });

    window.addEventListener("pointerdown", () => {
      root.dataset.pulse = "true";
      window.setTimeout(() => { root.dataset.pulse = "false"; }, 420);
    }, { passive: true });
  }
})();
