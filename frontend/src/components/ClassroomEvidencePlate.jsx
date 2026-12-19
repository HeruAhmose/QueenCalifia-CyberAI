import React, { useRef, useState } from "react";
import "./ClassroomEvidencePlate.css";

const labels = ["Role denied", "Below threshold", "Needs human review"];
const tones = ["#ffb196", "#f3cd88", "#94e6d5"];

function save(blob, name) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export default function ClassroomEvidencePlate({ role, score, guess, expected }) {
  const svg = useRef(null);
  const [exportState, setExportState] = useState("idle");
  const id = React.useId();
  const scoreText = (score / 100).toFixed(2);

  async function saveUhd() {
    if (!svg.current || exportState === "working") return;
    setExportState("working");
    const source = svg.current.cloneNode(true);
    source.setAttribute("width", "3840");
    source.setAttribute("height", "2160");
    const data = new Blob([new XMLSerializer().serializeToString(source)], {
      type: "image/svg+xml;charset=utf-8",
    });
    const url = URL.createObjectURL(data);
    try {
      const image = new Image();
      image.src = url;
      await image.decode();
      const canvas = document.createElement("canvas");
      canvas.width = 3840;
      canvas.height = 2160;
      const context = canvas.getContext("2d");
      if (!context) throw new Error("Canvas unavailable");
      context.drawImage(image, 0, 0, canvas.width, canvas.height);
      const blob = await new Promise(resolve => canvas.toBlob(resolve, "image/png"));
      if (!blob) throw new Error("PNG unavailable");
      save(blob, "queen-califia-classroom-example-3840x2160.png");
      setExportState("saved");
    } catch {
      setExportState("unavailable");
    } finally {
      URL.revokeObjectURL(url);
    }
  }

  return (
    <figure className="qc-classroom-plate">
      <svg ref={svg} xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 540"
        width="960" height="540" role="img" aria-labelledby={id + "-title " + id + "-description"}
        fontFamily="system-ui, sans-serif">
        <title id={id + "-title"}>Synthetic Classroom decisions at {scoreText} for the {role}</title>
        <desc id={id + "-description"}>Local prediction: {labels[guess]}. Reference policy: {labels[expected]}. No real action is taken.</desc>
        <rect width="960" height="540" fill="#0b141a" />
        <path d="M40 63H920M40 161H920M40 430H920" fill="none" stroke="#b59467" strokeOpacity=".48" strokeWidth="2" />
        <text x="40" y="46" fill="#e2be86" fontSize="23" letterSpacing="2">QUEEN CALIFIA / CLASSROOM</text>
        <text x="40" y="122" fill="#f5ead6" fontSize="48" fontWeight="600">One case. Two decisions.</text>
        <text x="42" y="196" fill="#dfd3bf" fontSize="28">{role.toUpperCase()} · CONFIDENCE {scoreText}</text>
        {[["LOCAL PREDICTION", guess], ["REFERENCE POLICY", expected]].map(([heading, answer], i) => {
          const x = 40 + i * 452;
          return <g key={heading}>
            <rect x={x} y="226" width="428" height="165" rx="3" fill="#13232b" stroke={tones[answer]} strokeOpacity=".68" />
            <text x={x + 22} y="272" fill="#dfd3bf" fontSize="24">{heading}</text>
            <text x={x + 22} y="332" fill={tones[answer]} fontSize="36" fontWeight="600">{labels[answer]}</text>
          </g>;
        })}
        <text x="40" y="479" fill="#f5ead6" fontSize="25">Synthetic exercise · No live action</text>
        <text x="40" y="516" fill="#a9bfc4" fontSize="22">Even a match does not authorize remediation.</text>
      </svg>
      <figcaption>
        <span>Classroom case illustration. Built from the example on this screen, not production results.</span>
        <button type="button" onClick={saveUhd} disabled={exportState === "working"}>
          Save 4K PNG
        </button>
        <span role="status">{exportState === "working" ? "Preparing 4K PNG…" :
          exportState === "saved" ? "4K PNG downloaded." :
          exportState === "unavailable" ? "4K export unavailable in this browser." : ""}</span>
      </figcaption>
    </figure>
  );
}
