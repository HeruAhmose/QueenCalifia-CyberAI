import React from "react";

export default function EquipmentPhoto({ name }) {
  const root = import.meta.env.BASE_URL + "photography/";
  const file = width => root + name + "-" + width + ".webp";
  return (
    <figure className="qc-equipment">
      <img alt="" data-photo={name} src={file(1920)} width={3840} height={2160}
        srcSet={[960, 1920, 3840].map(w => file(w) + " " + w + "w").join(", ")}
        sizes="100vw" decoding="async" fetchPriority="high" />
      <figcaption>
        <a href={root + "credits.html#" + name} target="_blank" rel="noopener noreferrer">
          Hardware reference · Photo credit
        </a>
      </figcaption>
    </figure>
  );
}
