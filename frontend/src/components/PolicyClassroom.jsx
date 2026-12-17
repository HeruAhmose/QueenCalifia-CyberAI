import React, { useState } from "react";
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
export default function PolicyClassroom() {
  React.useEffect(() => {
    if (location.hash === "#workshop")
      document.getElementById("workshop")?.scrollIntoView();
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
      <section aria-labelledby="field-title">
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
          <div className="qc-choose">
            {roles.map((r) => (
              <button
                key={r}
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
      <section id="workshop">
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
          <h2>
            Who signs <em>the order?</em>
          </h2>
          <p>
            Bring your team to the dispatch desk. Walk through a disputed
            decision, assign a reviewer and map what belongs in the audit
            record.
          </p>
          <label htmlFor="service">Request a quote</label>
          <select
            value={service}
            id="service"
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
