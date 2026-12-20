import React, { useState } from "react";
import ClassroomEvidencePlate from "./ClassroomEvidencePlate.jsx";
import {
  roles,
  rules,
  reference,
  seed,
  predict,
  teach,
  evaluate,
  complete,
} from "./classifier.js";
const copy = [
  "Viewer lacks authority",
  "Below the review threshold",
  "Send for human review",
];
const base = import.meta.env.BASE_URL;
const work = [
  "Decision review workshop",
  "AI governance assessment",
  "Custom training inquiry",
];
const dispatchChapters = [
  ["01", "Dispatch", "An alert reaches the loaded truck’s dispatch desk. An alert is evidence to review, not authority to act."],
  ["02", "Threshold", "For the analyst role, compare 0.91 with 0.92. One hundredth changes the policy outcome; the browser’s example learner is not the policy."],
  ["03", "Handoff", "A qualifying analyst request reaches a human reviewer. This exercise never isolates a computer or submits an actual request."],
];
const workshopChapters = [
  ["01", "The record", "A disputed dispatch case enters review. Put the alert and its confidence in the record, without treating either as approval."],
  ["02", "The reviewer", "Name the human reviewer separately from the person filing the request. A model prediction does not sign the order."],
  ["03", "The disposition", "Record the reviewer’s decision, rationale and time. This is a rehearsal. No order or inquiry is sent here."],
];

function FieldOpening({ label, chapters, onBegin, action }) {
  const [active, setActive] = useState(-1);
  const current = chapters[active];
  const status = React.useId();
  return <div className="qc-field-opening" aria-label={label}>
    <div className="qc-field-path" role="group" aria-label="Reveal a chapter">
      {chapters.map(([number, name], index) =>
        <button key={number} type="button" aria-pressed={active === index}
          aria-controls={status} onClick={() => setActive(index)}>
          <small>{number}</small><span>{name}</span>
        </button>
      )}
    </div>
    <div id={status} className="qc-field-readout" aria-live="polite" aria-atomic="true">
      {current ? <p key={current[0]}>{current[2]}</p> : <p>Choose a chapter to open the case.</p>}
    </div>
    <button className="qc-field-begin" type="button" onClick={onBegin}>{action} ↘</button>
  </div>;
}

export default function PolicyClassroom() {
  const start = React.useRef(null);
  const request = React.useRef(null);
  const workshop = React.useRef(null);
  React.useEffect(() => {
    if (window.location.hash !== "#workshop") return;
    // A direct fragment can arrive before the lazy Classroom mounts.
    const frame = requestAnimationFrame(() => {
      const target = workshop.current;
      if (!target || window.location.hash !== "#workshop" ||
          ![document.body, document.documentElement, target].includes(document.activeElement)) return;
      target.focus({ preventScroll: true });
      target.scrollIntoView({ behavior: "instant", block: "start" });
    });
    return () => cancelAnimationFrame(frame);
  }, []);
  const [role, setRole] = useState("analyst");
  const [score, setScore] = useState(91);
  const [model, setModel] = useState(seed);
  const [service, choose] = useState(work[0]);
  const expected = reference(role, score),
    guess = predict(model, role, score);
  const { matched, total } = evaluate(model);
  const count = model.analyst.length + model.viewer.length;
  const offer = "https://heruahmose.github.io/trai-portfolio/";
  const topic = "Queen Califia — " + service;
  const draft =
    "Please send scope, availability and a written quote for a " +
    service.toLowerCase() +
    ".\nTeam size: \nPreferred time zone: \nBusiness goal (no private data): ";
  return (
    <main className="qc-class">
      <section className="qc-field-dispatch" aria-labelledby="field-title">
        <img
          alt=""
          src={base + "studio/motion.webp"}
          srcSet={
            base +
            "studio/motion.webp 1672w, " +
            base +
            "studio/motion-uhd.webp 3840w"
          }
          sizes="100vw"
        />
        <nav>
          <a href={base + "#motion"}>← Queen Califia</a>
          <a href="#workshop">Paid team workshops ↘</a>
        </nav>
        <div className="qc-lesson">
          <small>Mela Nation · Dispatch / 01</small>
          <h1 id="field-title">
            The last <em>hundredth.</em>
          </h1>
          <p>
            The truck is loaded. An alert reaches dispatch. Can the request to
            isolate its computer go to a human reviewer?
          </p>
          <FieldOpening label="Dispatch evidence sequence" chapters={dispatchChapters}
            action="Try the training exercise" onBegin={() => start.current?.focus()} />
          <p className="qc-field-still"><small>Opening still: 0.91 · Adjust the exercise below.</small></p>
          <div className="qc-choose">
            {roles.map((r) => (
              <button
                key={r}
                ref={r === roles[0] ? start : undefined}
                aria-pressed={role === r}
                onClick={() => setRole(r)}
              >
                {r}
              </button>
            ))}
            <label htmlFor="confidence">
              Confidence &nbsp; {(score / 100).toFixed(2)}
            </label>
          </div>
          <input
            id="confidence"
            type="range"
            min="0"
            max="100"
            value={score}
            onChange={(e) => setScore(Number(e.target.value))}
          />
          <div className="qc-result" aria-live="polite">
            <p>
              <small>Local prediction</small> {copy[guess]}
            </p>
            <p>
              <small>QC policy</small> {copy[expected]}
            </p>
            <div>
              {rules[expected]} ·{" "}
              {expected === 2 ? "A person still decides." : "Request denied."}
            </div>
          </div>
          <ClassroomEvidencePlate role={role} score={score} guess={guess} expected={expected} />
          <div className="qc-choose">
            <button
              disabled={score % 2 === 0 || model[role].includes(score)}
              onClick={() => setModel(teach(model, role, score))}
            >
              {score % 2 === 0
                ? "Test case only"
                : model[role].includes(score)
                  ? "Example learned"
                  : "Teach this case"}
            </button>
            <button
              disabled={count === 100}
              onClick={() => setModel(complete())}
            >
              Train all 100
            </button>
            <button onClick={() => setModel(seed)}>Reset</button>
          </div>
          <p aria-live="polite">
            {count} training cases · {matched} of {total} held-out decisions
            match
          </p>
          <details>
            <summary>How the model learns</summary>
            <p>
              This browser trains a nearest-neighbor classifier from synthetic
              decisions captured with Queen Califia’s approval policy. It
              compares scores within the same role. Equal distances favor the
              lower score. Odd hundredths train the model. Even ones test it.
            </p>
            <p>
              After full training, try 0.92 as an analyst. The tie still fools
              the model. The policy has the final word. Reloading clears the
              session. No customer data, server training or real actions are
              involved.
            </p>
            <a href="https://github.com/HeruAhmose/QueenCalifia-CyberAI/blob/main/scripts/capture_policy_classroom.py">
              Inspect the capture code ↗
            </a>
          </details>
        </div>
      </section>
      <section className="qc-field-workshop" id="workshop" ref={workshop} tabIndex={-1} aria-labelledby="workshop-title">
        <img
          alt=""
          loading="lazy"
          src={base + "studio/califia.webp"}
          srcSet={
            base +
            "studio/califia.webp 1672w, " +
            base +
            "studio/califia-uhd.webp 3840w"
          }
          sizes="100vw"
        />
        <div className="qc-lesson">
          <small>AIT Consulting · Paid services / 02</small>
          <h2 id="workshop-title">
            Who signs <em>the order?</em>
          </h2>
          <p>
            Bring your team to the dispatch desk. Walk through a disputed
            decision, assign a reviewer and map what belongs in the audit
            record.
          </p>
          <FieldOpening label="Workshop review sequence" chapters={workshopChapters}
            action="Choose a workshop" onBegin={() => request.current?.focus()} />
          <label htmlFor="service">Request a quote</label>
          <select
            value={service}
            id="service"
            ref={request}
            onChange={(e) => choose(e.target.value)}
          >
            {work.map((w) => (
              <option key={w}>{w}</option>
            ))}
          </select>
          <div className="qc-choose">
            <a
              href={
                "mailto:aitconsult22@gmail.com?subject=" +
                encodeURIComponent(topic) +
                "&body=" +
                encodeURIComponent(draft)
              }
            >
              Draft inquiry ↗
            </a>
            <a href={offer + "contact/"}>Contact Jonathan ↗</a>
          </div>
          <p>
            Review and send the draft in your email app. Leave out credentials
            and sensitive incident details. Scope and fees require agreement. No
            payment is collected here.
          </p>
          <a href={offer + "mela-nation/"}>
            Return to the driver at Mela Nation →
          </a>
        </div>
      </section>
    </main>
  );
}
