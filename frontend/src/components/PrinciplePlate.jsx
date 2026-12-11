import React from "react";
// Original conceptual glyphs, not telemetry or measured data.
const motifs = [
"M110 60H340L420 140V300H110Z M340 60V140H420 M155 125H300M155 177H360M155 229H325 M475 145V231M445 188H505",
"M100 265H540 M320 70V265 M125 205L200 154 265 190 320 126 390 160 475 88 520 110 M100 167H540",
"M96 104L225 60 320 145 415 60 544 104V253L415 300 320 215 225 300 96 253Z M225 125A55 55 0 1 0 225 235A55 55 0 1 0 225 125 M415 125A55 55 0 1 0 415 235A55 55 0 1 0 415 125 M280 180H360",
"M110 60H270V300H110Z M145 115H235M145 165H235M145 215H235 M270 180H480M445 145L480 180 445 215 M510 132A48 48 0 1 0 510 228A48 48 0 1 0 510 132",
"M135 300V76H505V300M190 300V128H450V300 M320 80V302 M70 250H268M235 218L268 250 235 282",
"M100 75H230L280 125 230 175H100Z M100 205H230L280 255 230 305H100Z M340 60V300M350 180H465 M510 125L555 180 510 235 465 180Z",
"M100 130H540L320 52Z M145 155V275M260 155V275M380 155V275M495 155V275M95 290H545 M298 212L315 229 345 195",
"M160 95H480V265H160Z M160 95L480 265M480 95L160 265 M160 63A32 32 0 1 0 160 127A32 32 0 1 0 160 63 M480 233A32 32 0 1 0 480 297A32 32 0 1 0 480 233",
"M85 280H555 "+[38,48,44,46,72,128,190,63,205,155,90,176,58,120,40].map((h,i)=>"M"+(101+i*30)+" 278v-"+h).join(" "),
"M320 80A100 100 0 1 0 420 180 M420 180L390 152M420 180L448 150 M290 180L312 202 350 160 M80 180H185M455 180H560",
[0,1,2,3,4].map(i=>"M"+(130+i*95)+" 80l55 100-55 100-55-100Z M"+(130+i*95)+" 80v200").join(" ")+" M85 180H555",
[0,1,2,3].map(i=>"M"+(85+i*122)+" 125h105v110h-105Z M"+(110+i*122)+" 155h55m-55 25h55m-55 25h55").join(" ")+" M190 180H207M312 180H329M434 180H451"
];
export default function PrinciplePlate({id}){
  return <figure className="qc-principle-plate" data-qc-principle-plate={id}>
    <svg viewBox="0 0 640 360" aria-hidden="true" focusable="false">
      <rect width="640" height="360" fill="#0c161f"/>
      <g stroke="#bca16d" strokeWidth="1" opacity=".16">{Array.from({length:15},(_,i)=><path key={i} d={"M"+(i*48)+" 0V360 M0 "+(i*30)+"H640"}/>)}</g>
      <path d="M20 65V20H65M575 20H620V65M20 295V340H65M575 340H620V295" stroke="#bda474" strokeWidth="2" fill="none"/>
      <path d={motifs[Number(id)-1]} stroke="#d4b77e" fill="none" strokeWidth="4" strokeLinejoin="round" strokeLinecap="round"/>
      <text x="28" y="327" fill="#bfa679" fontSize="12" fontFamily="monospace">PLATE {id} / CONCEPT</text>
    </svg>
    <figcaption>Original explanatory illustration · Not live telemetry or a measured result.</figcaption>
  </figure>;
}
