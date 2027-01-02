import { useEffect, useState } from "react";

const link = (id) => `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
const plural = (n, word) => `${n.toLocaleString()} ${word}${n === 1 ? "" : "s"}`;

/** What her active rules can detect, by ATT&CK tactic, and whether the logs they need are arriving. */
export function CoverageMap({ get, C, Panel }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [picked, setPicked] = useState("");
  const [rules, setRules] = useState(null);

  useEffect(() => {
    let live = true;
    get("/api/v1/detections/coverage").then((d) => live && setData(d), (e) => live && setError(e.message));
    return () => { live = false; };
  }, [get]);

  useEffect(() => {
    if (!picked) return undefined;
    let live = true;
    setRules(null);
    get(`/api/v1/detections/coverage?technique=${encodeURIComponent(picked.split("|")[1])}`)
      .then((d) => live && setRules(d.rules), () => live && setRules([]));
    return () => { live = false; };
  }, [get, picked]);

  if (!data) {
    return <Panel title="Attack coverage" accent={C.amber}>
      <div className="qc-coverage-note" role={error ? "alert" : "status"}>{error ? `Her coverage can't be shown right now. ${error}` : "Loading…"}</div>
    </Panel>;
  }
  const arriving = data.sources.filter((s) => s.arriving);
  const most = Math.max(1, ...data.tactics.map((t) => t.rules));
  return (
    <Panel title="Attack coverage" accent={C.amber}>
      <div className="qc-coverage">
        {data.sigma_error && <p role="alert" className="qc-coverage-alert">{data.sigma_error}. Only her built-in rules are counted.</p>}
        <p className="qc-coverage-lead">{plural(data.rules, "active rule")} can spot <strong>{plural(data.techniques, "attack technique")}</strong>, if she gets the logs they need.</p>
        <p className={arriving.length ? "qc-coverage-note" : "qc-coverage-alert"} role="status">
          {arriving.length
            ? `Logs arriving in the last 24 hours cover ${plural(data.techniques_with_logs, "technique")}: ${arriving.map((s) => s.name).join(", ")}.`
            : "No logs are arriving, so none of these rules can catch anything yet."}
        </p>
        {data.tactics.map((t) => (
          <details key={t.id} className="qc-coverage-tactic">
            <summary>
              <span className="qc-coverage-name">{t.name}</span>
              <span className="qc-coverage-bar" aria-hidden="true"><i style={{ width: `${(t.rules / most) * 100}%` }} /><b style={{ width: `${(t.rules_with_logs / most) * 100}%` }} /></span>
              <span className="qc-coverage-count">{t.rules ? `${plural(t.rules, "rule")}, ${plural(t.techniques.length, "technique")}` : "No rules"}</span>
            </summary>
            {t.rules ? <div className="qc-coverage-techniques">
              {t.techniques.map((x) => {
                const key = `${t.id}|${x.id}`;
                return <button key={x.id} type="button" aria-expanded={picked === key} className={x.arriving ? "is-live" : ""}
                  aria-label={`${x.id}, ${plural(x.rules, "rule")}, ${x.arriving ? "logs arriving" : "no logs arriving"}`}
                  onClick={() => setPicked(picked === key ? "" : key)}>{x.id} <small>{x.rules}</small></button>;
              })}
            </div> : <p className="qc-coverage-note">None of her rules covers this stage. Much of it happens outside your own systems.</p>}
            {picked.startsWith(`${t.id}|`) && <div className="qc-coverage-rules" role="region" aria-label={`Rules for ${picked.split("|")[1]}`}>
              <a href={link(picked.split("|")[1])} target="_blank" rel="noreferrer">What {picked.split("|")[1]} is</a>
              {rules === null ? <p role="status">Loading…</p> : rules.length === 0 ? <p role="alert">The rules could not be loaded.</p> : <ul>{rules.map((r) => (
                <li key={r.id}>{r.url ? <a href={r.url} target="_blank" rel="noreferrer">{r.title}</a> : r.title}
                  <small>{r.level}. Needs: {r.source}{r.logs_arriving ? " (arriving)" : ""}. {r.author ? `By ${r.author}, Detection Rule License 1.1` : "Built in"}</small></li>))}</ul>}
            </div>}
          </details>
        ))}
        <details className="qc-coverage-tactic">
          <summary><span className="qc-coverage-name">Logs her rules need</span><span className="qc-coverage-count">{arriving.length} of {data.sources.length} arriving</span></summary>
          <ul className="qc-coverage-sources">{data.sources.map((s) => <li key={s.name}>{s.name}<small>{plural(s.rules, "rule")}. {s.arriving ? "Arriving" : "Not arriving"}</small></li>)}</ul>
        </details>
        <p className="qc-coverage-note">This counts rules. It is not a security score, and a rule does not catch every form of a technique. Technique labels come from the rules themselves. Arriving means received in the last 24 hours and since she last started.</p>
      </div>
    </Panel>
  );
}
