import React from "react";

export default function EquipmentPhoto({ name }) {
  const root = import.meta.env.BASE_URL + "photography/";
  const file = width => root + name + "-" + width + ".webp";
  // The board is a dimmed decorative backdrop. On narrow portraits, budget
  // half the full cover width while keeping the original crop and credit.
  const sizes = name === "board"
    ? "(max-width: 760px) max(100vw, 89vh), max(100vw, 178vh)"
    : "100vw";
  return (
    <figure className="qc-equipment">
      <img alt="" data-photo={name} src={file(1920)} width={3840} height={2160}
        srcSet={[960, 1920, 3840].map(w => file(w) + " " + w + "w").join(", ")}
        sizes={sizes} decoding="async" fetchPriority="high" />
      <figcaption>
        <a href={root + "credits.html#" + name} target="_blank" rel="noopener noreferrer">
          Hardware reference · Photo credit
        </a>{" · "}<a href={"https://heruahmose.github.io/trai-portfolio/photography/story.html#" + name} target="_blank" rel="noopener noreferrer">4K story</a>
        {name === "servers" && <> · <a href="https://heruahmose.github.io/trai-portfolio/studio/index.html#califia" target="_blank" rel="noopener noreferrer">Design study</a></>}
      </figcaption>
    </figure>
  );
}
