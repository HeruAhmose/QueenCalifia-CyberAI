import { spawn } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";

const PORT = Number(process.env.QC_EXPERIENCE_PORT || 4189);
const ROOT = await fs.mkdtemp(path.join(os.tmpdir(), "qc-experience-pages-"));
const BASE = `http://127.0.0.1:${PORT}/QueenCalifia-CyberAI/`;
const CDP_HTTP = "http://127.0.0.1:" + (process.env.QC_EXPERIENCE_CDP_PORT || 9239);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function waitFor(url, attempts = 80) {
  for (let i = 0; i < attempts; i++) {
    try {
      const response = await fetch(url);
      if (response.ok) return response;
    } catch {}
    await sleep(250);
  }
  throw new Error(`timeout ${url}`);
}

class CDP {
  constructor(url) {
    this.url = url;
    this.id = 0;
    this.pending = new Map();
  }
  async open() {
    this.ws = new WebSocket(this.url);
    await new Promise((resolve, reject) => {
      this.ws.addEventListener("open", resolve, { once: true });
      this.ws.addEventListener("error", reject, { once: true });
    });
    this.ws.addEventListener("message", (event) => {
      const msg = JSON.parse(event.data);
      if (msg.id && this.pending.has(msg.id)) {
        const pending = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        msg.error
          ? pending.reject(new Error(JSON.stringify(msg.error)))
          : pending.resolve(msg.result);
      }
    });
  }
  send(method, params = {}) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async eval(expression) {
    const result = await this.send("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (result.exceptionDetails) {
      throw new Error(result.exceptionDetails.text || "evaluation failed");
    }
    return result.result.value;
  }
  close() {
    this.ws?.close();
  }
}

await fs.mkdir(`${ROOT}/QueenCalifia-CyberAI`, { recursive: true });
await fs.cp("dist", `${ROOT}/QueenCalifia-CyberAI`, { recursive: true });
const server = spawn(
  "python3",
  ["-m", "http.server", String(PORT), "--directory", ROOT],
  { stdio: "ignore" },
);
let cdp;

try {
  await waitFor(BASE);
  await waitFor(`${CDP_HTTP}/json/version`);
  const targets = await (await fetch(`${CDP_HTTP}/json/list`)).json();
  const target = targets.find((item) => item.type === "page");
  if (!target?.webSocketDebuggerUrl) throw new Error("no page target");

  cdp = new CDP(target.webSocketDebuggerUrl);
  await cdp.open();
  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");
  await cdp.send("Page.addScriptToEvaluateOnNewDocument", {
    source: `(() => {
      window.__qcLayoutProbe = { maxOverflow: 0, maxScrollX: 0, transformedShell: false };
      function sampleLayout() {
        const root = document.documentElement;
        if (root) {
          window.__qcLayoutProbe.maxOverflow = Math.max(window.__qcLayoutProbe.maxOverflow, root.scrollWidth - root.clientWidth);
          window.__qcLayoutProbe.maxScrollX = Math.max(window.__qcLayoutProbe.maxScrollX, Math.abs(window.scrollX));
          if (matchMedia('(prefers-reduced-motion: reduce)').matches) {
            for (const shell of document.querySelectorAll('[data-qc-shell-motion]')) {
              const style = getComputedStyle(shell);
              const scaled = style.transform !== 'none' && !new DOMMatrixReadOnly(style.transform).isIdentity;
              if (scaled || (style.filter !== 'none' && style.filter !== 'blur(0px)')) {
                window.__qcLayoutProbe.transformedShell = true;
              }
            }
          }
        }
        requestAnimationFrame(sampleLayout);
      }
      requestAnimationFrame(sampleLayout);
      const Native = window.AudioContext || window.webkitAudioContext;
      window.__qcAudioProbe = { contexts: 0, oscillators: 0 };
      if (!Native) return;
      const Wrapped = new Proxy(Native, {
        construct(Target, args) {
          const ctx = new Target(...args);
          window.__qcAudioProbe.contexts++;
          const nativeOscillator = ctx.createOscillator.bind(ctx);
          ctx.createOscillator = (...oscArgs) => {
            window.__qcAudioProbe.oscillators++;
            return nativeOscillator(...oscArgs);
          };
          return ctx;
        }
      });
      window.AudioContext = Wrapped;
      if (window.webkitAudioContext) window.webkitAudioContext = Wrapped;
    })();`,
  });

  const exhibitionChecks = [];
  async function checkExhibition(placement, width, height, nativeExpected=false) {
    const trigger = '[data-qc-exhibition-trigger="' + placement + '"]';
    const dialog = '[data-qc-exhibition="' + placement + '"]';
    const target = dialog + '[open]';
    const ready = await cdp.eval(`(() => {
      const trigger = document.querySelector(${JSON.stringify(trigger)});
      const dialog = document.querySelector(${JSON.stringify(dialog)});
      if (!trigger || !dialog || dialog.open || dialog.querySelector('img')) return false;
      trigger.scrollIntoView({block:'center'});
      const r = trigger.getBoundingClientRect();
      trigger.focus();
      return r.width > 0 && r.height >= 44 && r.left >= 0 &&
        r.right <= innerWidth && trigger.contains(document.elementFromPoint(r.x+r.width/2,r.y+r.height/2));
    })()`);
    if (!ready) throw new Error("Exhibition trigger not reachable " + placement + " " + width);
    const before = await cdp.eval("JSON.stringify(window.__qcAudioProbe)");
    await cdp.send("Input.dispatchKeyEvent",{type:"keyDown",key:" ",code:"Space",windowsVirtualKeyCode:32,text:" "});
    await cdp.send("Input.dispatchKeyEvent",{type:"keyUp",key:" ",code:"Space",windowsVirtualKeyCode:32});
    let opened=false;
    for(let i=0;i<40&&!opened;i++){await sleep(50);opened=await cdp.eval(`Boolean(document.querySelector(${JSON.stringify(target)} + ' [data-qc-principle]'))`);}
    if(!opened) throw new Error("Exhibition keyboard open failed " + placement);
    const opening=await cdp.eval(`(async()=>{
      const d=document.querySelector(${JSON.stringify(target)});
      const img=d.querySelector('[data-qc-core-banner] img');
      await img.decode();
      const pixels=await (await fetch(img.currentSrc)).arrayBuffer();
      const bitmap=await createImageBitmap(new Blob([pixels]));
      const digest=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",pixels))).map(v=>v.toString(16).padStart(2,"0")).join("");
      return {count:d.querySelectorAll('[data-qc-principle]').length,
        focus:document.activeElement===d.querySelector('.qc-twelve-header button'),
        grid:getComputedStyle(d.querySelector('.qc-twelve-index')).gridTemplateColumns.split(' ').length,
        width:innerWidth, height:innerHeight,
        decoded:bitmap.width===(${nativeExpected}?3840:1600)&&bitmap.height===(${nativeExpected}?2160:900)&&digest===(${nativeExpected}?"306781d29f3ad8f94c9b396b3e83b7ef80c3ca1d842e720f8884c8dec8451774":"7c94c3e1c754757ddba1e56a7c47886d0ed35dd667d1c634c7843fb5f9919854"),
        fullArt:getComputedStyle(img).objectFit==='contain',
        overflow:Math.max(d.scrollWidth-d.clientWidth,document.documentElement.scrollWidth-innerWidth),
        boundary:d.innerText.includes('No live telemetry, authentication, approval, or action execution'),
        disclosure:d.innerText.includes('Direct native 3840 × 2160 render')&&d.innerText.includes('Not physical hardware')&&img.loading==='lazy'&&img.alt.includes('Conceptual Sovereign Core sculpture')
      };
    })()`);
    if(opening.count!==12||!opening.focus||opening.width!==width||opening.height!==height||!opening.decoded||
      opening.overflow>1||!opening.boundary||!opening.disclosure||!opening.fullArt||(width<=760&&opening.grid!==2)) throw new Error("Exhibition open " + JSON.stringify(opening));
    const cognition = await cdp.eval(`(async()=>{
      const d=document.querySelector(${JSON.stringify(target)});
      const section=d.querySelector('[data-qc-cognitive-journey]');
      if(!section)return null;
      const selectors=[...section.querySelectorAll('.qc-cognitive-selector button')];
      const results=[];
      for(const b of selectors){
        b.focus();b.click();
        await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));
        results.push({roles:[...section.querySelectorAll('[data-qc-cognitive-role]')].map(r=>r.dataset.qcCognitiveRole),
          selected:section.querySelectorAll('.qc-cognitive-selector button[aria-pressed="true"]').length,
          link:section.querySelector('.qc-cognitive-detail a')?.href,
          overflow:Math.max(section.scrollWidth-section.clientWidth,d.scrollWidth-d.clientWidth)});
      }
      section.querySelector('.qc-cognitive-governance-jump')?.click();
      await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));
      return {results,
        brand:d.querySelector('.qc-twelve-banner-copy>p:first-child')?.textContent,
        architecture:section.querySelector('.qc-cognitive-fact')?.textContent.includes('10 bounded callable roles')&&section.querySelector('.qc-cognitive-fact')?.textContent.includes('2 unqualified roles'),
        noLive:section.innerText.includes('not a claim of biological consciousness')&&section.innerText.includes('not a claim of physical neural wiring'),
        vector:section.querySelector('svg.qc-cognitive-circuit')?.getAttribute('viewBox')==='0 0 680 480',
        jump:document.activeElement===d.querySelector('.qc-twelve-governance-title')};
    })()`);
    const expectedCognition=[
      ["input_router","scope_guard"],
      ["arithmetic","provenance","entity_grounding","evidence_retrieval","conflict_review","relation_deduction"],
      ["answer_synthesis","independent_verification"],["open_domain_reasoning","learning_promotion"]
    ];
    if(!cognition||cognition.results.length!==4||!cognition.architecture||!cognition.noLive||!cognition.vector||!cognition.jump||
      cognition.brand!=="QUEEN CALIFIA / SOVEREIGN CYBERAI"||
      cognition.results.some((r,i)=>JSON.stringify(r.roles)!==JSON.stringify(expectedCognition[i])||
        r.selected!==1||r.overflow>1||!r.link?.startsWith("https://github.com/HeruAhmose/QueenCalifia-CyberAI/blob/4314fd90a517f33561ea939f2841100df15c68fa/tests/test_specialists_runtime.py#L")))
      throw new Error("Cognitive exhibition "+JSON.stringify(cognition));
    const chapters=[];
    for(let n=1;n<=12;n++){
      const id=String(n).padStart(2,"0");
      const state=await cdp.eval(`(async()=>{
        const d=document.querySelector(${JSON.stringify(target)});
        const button=d.querySelector('[data-qc-principle="'+${JSON.stringify(id)}+'"]');
        button.focus();button.click();
        await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));
        const c=d.querySelector('[data-qc-chapter]');
        const figures=[...c.querySelectorAll('[data-qc-movement-art]')];
        const art=figures[0]?.querySelector('img');if(art) await art.decode();
        return {id:c.dataset.qcChapter,plate:c.querySelector('[data-qc-principle-plate]').dataset.qcPrinciplePlate,
          active:d.querySelectorAll('[data-qc-principle][aria-pressed="true"]').length,
          links:[...c.querySelectorAll('a')].map(a=>a.href),
          prev:d.querySelector('.qc-twelve-pagination button:first-child').disabled,
          next:d.querySelector('.qc-twelve-pagination button:last-child').disabled,
          artCount:figures.length,art:art?{width:art.naturalWidth,height:art.naturalHeight,src:art.currentSrc}:null,
          overflow:Math.max(d.scrollWidth-d.clientWidth,c.scrollWidth-c.clientWidth)
        };
      })()`);
      const expected=n<=2?"form":n>=10?"continuity":null;
      if(state.id!==id||state.plate!==id||state.active!==1||state.links.length!==2||
        state.links.some(l=>!l.startsWith("https://github.com/HeruAhmose/QueenCalifia-CyberAI/blob/cab214e90da530c1fc0d83eb4bd7f5cb69c4a92b/"))||
        state.prev!==(n===1)||state.next!==(n===12)||state.overflow>1||
        (expected ? state.artCount!==1||state.art.width!==1280||state.art.height!==720||
          state.art.src!==new URL("qc-assets/cinematic/"+expected+".webp",BASE).href : state.artCount!==0))
        throw new Error("Exhibition chapter "+id+" "+JSON.stringify(state));
      chapters.push(id);
    }
    await cdp.eval(`document.querySelector(${JSON.stringify(target)}).scrollTop=0`);
    const screen=await cdp.send("Page.captureScreenshot",{format:"png",fromSurface:true,captureBeyondViewport:false});
    const data=Buffer.from(screen.data,"base64");
    if(data.readUInt32BE(16)!==width*(nativeExpected?3:1)||data.readUInt32BE(20)!==height*(nativeExpected?3:1)) throw new Error("Screenshot dimensions");
    await fs.writeFile("qc-sovereign-"+placement+"-"+width+(nativeExpected?"-native4k":"")+".png",data);
    await cdp.send("Input.dispatchKeyEvent",{type:"keyDown",key:"Escape",code:"Escape",windowsVirtualKeyCode:27});
    await cdp.send("Input.dispatchKeyEvent",{type:"keyUp",key:"Escape",code:"Escape",windowsVirtualKeyCode:27});
    await sleep(100);
    const closed=await cdp.eval(`(() => {
      const d=document.querySelector(${JSON.stringify(dialog)});
      return !d.open && !d.querySelector('img') && document.activeElement===document.querySelector(${JSON.stringify(trigger)});
    })()`);
    if(!closed||await cdp.eval("JSON.stringify(window.__qcAudioProbe)")!==before) throw new Error("Exhibition closure/consent failure");
    exhibitionChecks.push({placement,width,height,nativeExpected,chapters,cognitiveRoles:cognition.results.flatMap(r=>r.roles),cognitiveJump:cognition.jump,focusRestored:closed,artworkUnmounted:true,silent:true});
  }

  async function checkGalleryArt(file, nativeExpected=false) {
    const state=await cdp.eval(`(async()=>{
      const e=document.querySelector('.qc-classic-picture img[data-art-layer="current"]');
      if(!e)return null;
      await e.decode();
      const b=await(await fetch(e.currentSrc)).arrayBuffer();
      const image=await createImageBitmap(new Blob([b]));
      const digest=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',b))).map(v=>v.toString(16).padStart(2,'0')).join('');
      const r=e.getBoundingClientRect();
      const visible=Math.max(0,Math.min(r.bottom,innerHeight)-Math.max(r.top,0));
      return {file:e.dataset.artFile,width:image.width,height:image.height,digest,
        visible:visible>=Math.min(r.height*.5,120),
        caption:document.querySelector('.qc-classic-gallery figcaption').innerText,
        galleryCount:document.querySelector('.qc-classic-film')?.innerText.includes('/ 05'),
        noFantasy:[...document.querySelectorAll('.qc-classic-picture img')].every(i=>!['vow','ridge','motion'].includes(i.dataset.artFile)),
        status:document.querySelector('.qc-classic-cognitive-status')?.innerText.includes('2 unqualified roles'),
        audio:document.querySelector('[data-qc-sound]')?.dataset.qcSound,
        links:[...document.querySelectorAll('.qc-classic-rail nav a,.qc-classic-gallery figcaption a')].map(l=>{
          const icon=l.querySelector('svg.qc-classic-nav-arrow');
          const p=new URL(l.href);
          const rect=icon?.getBoundingClientRect();
          return {href:p.search+p.hash,icon:!!icon&&icon.getAttribute('aria-hidden')==='true'&&!!icon.querySelector('path')&&rect.width>0&&rect.height>0&&!l.textContent.includes('↗')};
        })};
    })()`);
    const core=nativeExpected?
      {width:3840,height:2160,digest:"306781d29f3ad8f94c9b396b3e83b7ef80c3ca1d842e720f8884c8dec8451774"}:
      {width:1600,height:900,digest:"7c94c3e1c754757ddba1e56a7c47886d0ed35dd667d1c634c7843fb5f9919854"};
    const extraPlates={
      "evidence-weave":{small:"4eceaf09f9924da833080eb1c2c0c7b8e2cbae82e5d972056122eef10ae18107",native:"9da2e83f3de995a98c4ae8ee5c840b1cd912b0478baf43c8ebd5af0fd8e5f4f4"},
      "authority-gate":{small:"c96e7bab29edd719ec213bf15bfbda1dab6d74bb78cd0367249329ae72e905f9",native:"1457d6ab396cd8568538b6e61a898b474075d136aa07ee912ad7c45c90a5d03e"}
    };
    const expected=file==="crown"?{width:1672,height:941,digest:"1f61baf251fc95346d12674c206a48513d2c6c1be684a496c91405cd0148ae72"}:file==="califia"?{width:1672,height:941,digest:"bca6c9052743c860bbf3ab2df3b3e89d1a426eea06158b8a580aaa2398fb62d0"}:extraPlates[file]?{width:nativeExpected?3840:1600,height:nativeExpected?2160:900,digest:extraPlates[file][nativeExpected?"native":"small"]}:core;
    const caption=file==="crown"?"Sovereign portrait":file==="califia"?"The intelligence behind the interface":"Original native UHD concept render";
    const expectedLinks=["?replay=1#califia","?classroom=1","?classroom=1#workshop","?command=1","?replay=1#califia"];
    if(!state||state.file!==file||Object.keys(expected).some(k=>state[k]!==expected[k])||!state.visible||!state.caption.includes(caption)||!state.galleryCount||!state.noFantasy||!state.status||state.audio!=="off"||
      state.links?.length!==expectedLinks.length||state.links.some((l,i)=>!l.icon||l.href!==expectedLinks[i]))
      throw new Error("Curated QC gallery "+JSON.stringify(state));
    return state;
  }
  async function checkCuratedSequence(nativeExpected=false) {
    const choose = async (label, file) => {
      // Fixed program strings only; no dynamic selector or code construction.
      const clicked=label==="Next artwork"
        ? await cdp.eval(`(()=>{const b=document.querySelector('.qc-classic-film button[aria-label="Next artwork"]'); if(!b)return false;b.click();return true})()`)
        : await cdp.eval(`(()=>{const b=document.querySelector('.qc-classic-film button[aria-label="Previous artwork"]'); if(!b)return false;b.click();return true})()`);
      if(!clicked)throw new Error("Manual artwork control missing");
      for(let n=0;n<60;n++){
        const current=await cdp.eval(`document.querySelector('.qc-classic-picture img[data-art-layer="current"]')?.dataset.artFile`);
        if(current===file)return;
        await sleep(50);
      }
      throw new Error("Manual artwork failed "+file);
    };
    const portrait=await checkGalleryArt("crown");
    await choose("Next artwork","sovereign-core");
    const core=await checkGalleryArt("sovereign-core",nativeExpected);
    await choose("Next artwork","evidence-weave");
    const evidence=await checkGalleryArt("evidence-weave",nativeExpected);
    await choose("Next artwork","authority-gate");
    const authority=await checkGalleryArt("authority-gate",nativeExpected);
    await choose("Next artwork","califia");
    const reflection=await checkGalleryArt("califia");
    await choose("Next artwork","crown");
    const wrapped=await checkGalleryArt("crown");
    await choose("Previous artwork","califia");
    await choose("Previous artwork","authority-gate");
    await choose("Previous artwork","evidence-weave");
    await choose("Previous artwork","sovereign-core");
    await choose("Previous artwork","crown");
    return {portrait,core,evidence,authority,reflection,wrapped,restored:await checkGalleryArt("crown")};
  }
  const curatedGalleryChecks=[];
  await cdp.send("Page.navigate", { url: BASE });
  await sleep(1200);
  await cdp.eval(
    `localStorage.removeItem('qc_audio_enabled');
     for (const storage of [localStorage, sessionStorage]) {
       storage.setItem('qc_api_key', 'legacy-test-credential');
       storage.setItem('qc_admin_key', 'legacy-test-admin');
     }
     location.reload(); true`,
  );
  await sleep(1200);

  const legacyCredentialsCleared = await cdp.eval(
    `[localStorage, sessionStorage].every(storage =>
      storage.getItem('qc_api_key') === null && storage.getItem('qc_admin_key') === null)`,
  );
  if (!legacyCredentialsCleared) throw new Error("legacy credentials remain in browser storage");

  const initial = await cdp.eval(`(() => ({
    opening: document.querySelector('.qc-sovereign-awakening')?.dataset.qcOpening,
    startingArt: document.querySelector('.qc-classic-picture [data-art-layer="current"]')?.dataset.artFile,
    scanMotion: getComputedStyle(document.querySelector('.qc-awaken-holo-scan')).animationName,
    sound: document.querySelector('[data-qc-sound]')?.dataset.qcSound,
    pressed: document.querySelector('[data-qc-sound]')?.getAttribute('aria-pressed'),
    probe: window.__qcAudioProbe,
    phase: document.querySelector('.qc-sovereign-awakening')?.dataset.qcAwakeningPhase,
    scanTop: document.querySelector('.qc-awaken-holo-scan') ? getComputedStyle(document.querySelector('.qc-awaken-holo-scan')).top : null,
    favicons: [...document.querySelectorAll('link[rel~="icon"]')].map(link => link.href),
    manifest: document.querySelector('link[rel="manifest"]')?.href || null
  }))()`);
  if (
    initial.opening !== "classic" ||
    initial.startingArt !== "crown" ||
    initial.scanMotion !== "none" ||
    initial.sound !== "off" ||
    initial.pressed !== "false" ||
    initial.probe.contexts !== 0 ||
    initial.probe.oscillators !== 0 ||
    initial.phase !== "sealed"
  ) {
    throw new Error(`initial audio contract failed ${JSON.stringify(initial)}`);
  }
  if (initial.favicons.length < 1 || !initial.manifest) {
    throw new Error("favicon/manifest binding missing");
  }
  if (!initial.scanTop) throw new Error("holographic scan line missing");
  await cdp.send("Emulation.setDeviceMetricsOverride",{width:1440,height:900,mobile:false,deviceScaleFactor:1});
  curatedGalleryChecks.push(await checkCuratedSequence());
  await checkExhibition("entry",1440,900);



  await cdp.eval(
    `([...document.querySelectorAll('button')].find(button => button.textContent.includes('AWAKEN SOVEREIGN INTELLIGENCE')))?.click(); true`,
  );
  await sleep(350);
  const afterAwaken = await cdp.eval(`(() => ({
    sound: document.querySelector('[data-qc-sound]')?.dataset.qcSound,
    probe: window.__qcAudioProbe,
    phase: document.querySelector('.qc-sovereign-awakening')?.dataset.qcAwakeningPhase
  }))()`);
  if (
    afterAwaken.sound !== "off" ||
    afterAwaken.probe.contexts !== 0 ||
    afterAwaken.probe.oscillators !== 0 ||
    afterAwaken.phase !== "linking"
  ) {
    throw new Error(
      `awakening improperly changed audio consent ${JSON.stringify(afterAwaken)}`,
    );
  }

  const scanTopDuring = await cdp.eval(
    `getComputedStyle(document.querySelector('.qc-awaken-holo-scan')).top`,
  );
  await sleep(450);
  const scanTopAfter = await cdp.eval(
    `getComputedStyle(document.querySelector('.qc-awaken-holo-scan')).top`,
  );
  if (scanTopAfter === scanTopDuring) throw new Error("user-initiated awakening did not move");

  await cdp.eval(`document.querySelector('[data-qc-sound]')?.click(); true`);
  await sleep(350);
  const enabled = await cdp.eval(`(() => ({
    sound: document.querySelector('[data-qc-sound]')?.dataset.qcSound,
    probe: window.__qcAudioProbe
  }))()`);
  if (
    enabled.sound !== "on" ||
    enabled.probe.contexts < 1 ||
    enabled.probe.oscillators < 1
  ) {
    throw new Error(`explicit sound opt-in failed ${JSON.stringify(enabled)}`);
  }

  await cdp.eval(`document.querySelector('[data-qc-sound]')?.click(); true`);
  await sleep(300);
  const mutedBefore = await cdp.eval(`window.__qcAudioProbe.oscillators`);
  await sleep(1800);
  await cdp.eval(
    `([...document.querySelectorAll('button')].find(button => button.textContent.includes('ENTER COMMAND FIELD')))?.click(); true`,
  );
  let commandSettled = false;
  for (let attempt = 0; attempt < 100; attempt++) {
    commandSettled = await cdp.eval(`(() => {
      const shell = document.querySelector('[data-qc-shell-motion="dashboard"]');
      if (!shell || !shell.querySelector('[data-qc-command-frame]')) return false;
      const style = getComputedStyle(shell);
      return style.opacity === '1' && (style.transform === 'none' || new DOMMatrixReadOnly(style.transform).isIdentity);
    })()`);
    if (commandSettled) break;
    await sleep(100);
  }
  if (!commandSettled)
    throw new Error("command field transition did not finish");
  // No credential or action is submitted. An unauthenticated command field must not
  // derive security assurances from placeholder zeros.
  let unauthenticatedPosture = null;
  for (let attempt = 0; attempt < 50; attempt++) {
    unauthenticatedPosture = await cdp.eval(`(() => {
      const panel = document.querySelector('[data-testid="qc-posture-unavailable"]');
      const headline = document.querySelector('[data-testid="qc-posture-headline"]');
      return {
        unknown: Boolean(panel?.innerText.includes('NOT EVALUATED')),
        header: headline?.innerText || null,
        falseClear: headline?.innerText.includes('ALL CLEAR') || /\\b100\\s*SECURE\\b/.test(document.body.innerText),
      };
    })()`);
    if (unauthenticatedPosture.unknown && unauthenticatedPosture.header === "THREAT STATUS UNKNOWN") break;
    await sleep(100);
  }
  if (!unauthenticatedPosture?.unknown ||
      unauthenticatedPosture.header !== "THREAT STATUS UNKNOWN" ||
      unauthenticatedPosture.falseClear)
    throw new Error(`Unauthenticated posture falsely assessed: ${JSON.stringify(unauthenticatedPosture)}`);
  const mutedAfter = await cdp.eval(`window.__qcAudioProbe.oscillators`);
  if (mutedAfter !== mutedBefore) {
    throw new Error(
      `mute failed to suppress command SFX ${mutedBefore}->${mutedAfter}`,
    );
  }

  const layout = await cdp.eval(`(() => ({
    transition: window.__qcLayoutProbe,
    broken: [...document.images]
      .filter(image => image.complete && image.naturalWidth === 0)
      .map(image => image.src),
    overflow: Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth)
  }))()`);
  if (
    layout.broken.length ||
    layout.overflow > 1 ||
    layout.transition.maxOverflow > 1 ||
    layout.transition.maxScrollX > 0
  ) {
    throw new Error(`layout/assets failed ${JSON.stringify(layout)}`);
  }

  // No credentials or operations: expert navigation must not show live-zero claims
  // from unavailable data. A rapid tab switch must replace the old panel.
  await cdp.eval(`document.querySelector('button[title="Switch to Expert Mode"]')?.click(); true`);
  const unauthenticatedDataTabs = [];
  for (const tab of ["predictor", "telemetry", "mesh", "incidents"]) {
    await cdp.eval(`document.querySelector('#tab-${tab}')?.click(); true`);
    let observed = false;
    for (let attempt = 0; attempt < 50; attempt++) {
      observed = await cdp.eval(`Boolean(document.querySelector('#tab-${tab}[aria-selected="true"]') &&
        document.querySelector('#tabpanel-${tab} [data-testid="qc-data-unavailable"]')?.innerText.includes('NOT EVALUATED'))`);
      if (observed) break;
      await sleep(100);
    }
    if (!observed) throw new Error(`Unavailable data panel presented misleading state: ${tab}`);
    unauthenticatedDataTabs.push(tab);
  }
  await cdp.eval(`document.querySelector('#tab-qc')?.click(); true`);
  await cdp.eval(`document.querySelector('#tab-research')?.click(); true`);
  let rapidTabSwitch = false;
  for (let attempt = 0; attempt < 50; attempt++) {
    rapidTabSwitch = await cdp.eval(`Boolean(document.querySelector('#tab-research[aria-selected="true"]') &&
      document.querySelector('#tabpanel-research') && !document.querySelector('#tabpanel-qc'))`);
    if (rapidTabSwitch) break;
    await sleep(100);
  }
  if (!rapidTabSwitch) throw new Error("Rapid tab selection retained the previous command panel");
  // A real Chrome control-path test, but all API responses below are synthetic.
  // Never send a credential, a manual cycle, or a status query to any live host.
  const learningFlag = "qc.fixture.manual-learning";
  const learningCounts = "qc.fixture.manual-learning.counts";
  const learningMode = "qc.fixture.manual-learning.mode";
  const learningFixture = `(() => {
    if (sessionStorage.getItem("qc.fixture.manual-learning") !== "1") return;
    const original = window.fetch.bind(window);
    window.__qcRestoreLearningFetch = () => { window.fetch = original; };
    const read = () => JSON.parse(sessionStorage.getItem("qc.fixture.manual-learning.counts") || "{}");
    const bump = name => { const c = read(); c[name] = (c[name] || 0) + 1;
      sessionStorage.setItem("qc.fixture.manual-learning.counts", JSON.stringify(c)); return c[name]; };
    const json = (value,status=200) => Promise.resolve(new Response(JSON.stringify(value),
      {status,headers:{"Content-Type":"application/json"}}));
    window.fetch = (input,init={}) => {
      const u = new URL(typeof input === "string" ? input : input.url, location.href);
      const method = (init.method || input.method || "GET").toUpperCase();
      if (!u.pathname.includes("/api/") && !u.pathname.endsWith("/healthz")) return original(input,init);
      if (u.pathname.endsWith("/api/identity/learning/cycle/run")) {
        bump("manual");
        if (method !== "POST" || init.body !== "{}" || init.redirect !== "error") bump("badContract");
        if (new Headers(init.headers || {}).has("X-QC-Admin-Key") ||
            new Headers(init.headers || {}).has("X-QC-API-Key")) bump("credentialHeaders");
        if (sessionStorage.getItem("qc.fixture.manual-learning.mode") === "ambiguous")
          return json({error:"synthetic response lost after accepted invocation"},502);
        return json({ok:true,run_at:"2001-01-01T00:00:00.000Z",
          generated:{proposals:0,reflections:1,rules:0,self_notes:1},
          sensed:{conversation_turns:0,market_snapshots:0,forecast_runs:0,audit_events:0}});
      }
      if (method !== "GET") { bump("unexpectedMutation"); return json({error:"fixture-denied"},403); }
      if (u.pathname.endsWith("/api/identity/state")) {
        bump("state");
        return json({pending_items:0,approved_rules_count:0,approved_notes_count:0,
          memory_lanes:{},identity_summary:"Fictional browser state, no proposal executed."});
      }
      if (u.pathname.endsWith("/api/identity/memory/pending")) {
        const n=bump("readQueue"); return n===1 ? json({error:"synthetic transient GET"},502) : json({items:[]});
      }
      if (u.pathname.endsWith("/api/identity/provider-status")) return json({current:{}});
      if (u.pathname.endsWith("/api/identity/missions")) return json({items:[]});
      return json({error:"only synthetic identity endpoints are available"},401);
    };
  })();`;
  const readLearningCounts = () => cdp.eval(`JSON.parse(sessionStorage.getItem(${JSON.stringify(learningCounts)}) || "{}")`);
  const waitLearning = async (expression, label, attempts=80) => {
    for (let i=0;i<attempts;i++) {
      if (await cdp.eval(expression)) return;
      await sleep(100);
    }
    throw new Error("Manual proposal-cycle browser fixture: "+label);
  };
  const clickLearning = async () => {
    await waitLearning(`Boolean(document.querySelector('#tab-identity'))`, "expert identity tab missing");
    await cdp.eval(`document.querySelector('#tab-identity').click(); true`);
    await waitLearning(`[...document.querySelectorAll('#tabpanel-identity button')].some(b=>b.textContent.trim().endsWith('Learning'))`, "Learning navigation missing");
    await cdp.eval(`[...document.querySelectorAll('#tabpanel-identity button')].find(b=>b.textContent.trim().endsWith('Learning')).click(); true`);
    await waitLearning(`[...document.querySelectorAll('#tabpanel-identity button')].some(b=>b.textContent.trim()==='Run Proposal Cycle')`, "manual cycle button missing");
  };
  // Prevent any real backend request even if a regression bypasses the fetch fixture.
  await cdp.send("Network.enable");
  await cdp.send("Network.setBlockedURLs", {urls:["*://qc.tamerian-materials.com/*","*://localhost:5000/*","*://127.0.0.1:5000/*"]});
  await cdp.eval(`sessionStorage.setItem(${JSON.stringify(learningFlag)},"1");
    sessionStorage.removeItem(${JSON.stringify(learningCounts)});
    sessionStorage.setItem(${JSON.stringify(learningMode)},"confirmed"); true`);
  const learningInit = await cdp.send("Page.addScriptToEvaluateOnNewDocument",{source:learningFixture});
  await cdp.eval(learningFixture);
  await clickLearning();
  await waitLearning(`JSON.parse(sessionStorage.getItem(${JSON.stringify(learningCounts)}) || "{}").readQueue===2`,
    "ordinary pending-queue GET did not retry the 502");
  const confirmedBefore = await readLearningCounts();
  await cdp.eval(`(() => {
    const b=[...document.querySelectorAll('#tabpanel-identity button')].find(x=>x.textContent.trim()==='Run Proposal Cycle');
    b.click(); b.click(); return true;
  })()`);
  await waitLearning(`document.querySelector('#tabpanel-identity')?.innerText.includes('2001-01-01T00:00:00.000Z')`,
    "valid synthetic response was not displayed");
  await waitLearning(`JSON.parse(sessionStorage.getItem(${JSON.stringify(learningCounts)}) || "{}").readQueue===3`,
    "confirmed action did not refresh the ordinary queue");
  const confirmedAfter=await readLearningCounts();
  if(confirmedAfter.manual!==1 || confirmedAfter.state!==confirmedBefore.state ||
     confirmedAfter.badContract || confirmedAfter.credentialHeaders || confirmedAfter.unexpectedMutation)
    throw new Error("Confirmed synthetic action unexpectedly repeated or refreshed cycle-scheduling state: "+JSON.stringify(confirmedAfter));
  // Now an ambiguous proxy response, with two immediate user clicks.
  await waitLearning(`[...document.querySelectorAll('#tabpanel-identity button')].some(b=>b.textContent.trim()==='Run Proposal Cycle' && !b.disabled)`,
    "confirmed action did not re-enable the button");
  await cdp.eval(`sessionStorage.setItem(${JSON.stringify(learningMode)},"ambiguous"); true`);
  await cdp.eval(`(() => {
    const b=[...document.querySelectorAll('#tabpanel-identity button')].find(x=>x.textContent.trim()==='Run Proposal Cycle');
    b.click(); b.click(); return true;
  })()`);
  await waitLearning(`document.querySelector('#tabpanel-identity')?.innerText.includes('outcome unconfirmed') &&
    [...document.querySelectorAll('#tabpanel-identity button')].find(x=>x.textContent.trim()==='Run Proposal Cycle')?.disabled`,
    "ambiguous outcome was not held truthfully");
  await sleep(1800); // exceeds the normal first transient retry interval
  const ambiguousAfter=await readLearningCounts();
  if(ambiguousAfter.manual!==2 || ambiguousAfter.state!==confirmedAfter.state ||
     ambiguousAfter.readQueue!==confirmedAfter.readQueue || ambiguousAfter.badContract ||
     ambiguousAfter.credentialHeaders || ambiguousAfter.unexpectedMutation)
    throw new Error("Ambiguous synthetic action retried or initiated other calls: "+JSON.stringify(ambiguousAfter));
  // Remount the actual panel, then a full same-tab navigation/reload.
  await cdp.eval(`document.querySelector('#tab-research').click(); true`);
  await waitLearning(`Boolean(document.querySelector('#tabpanel-research'))`, "tab did not remount");
  await clickLearning();
  await waitLearning(`[...document.querySelectorAll('#tabpanel-identity button')].find(x=>x.textContent.trim()==='Run Proposal Cycle')?.disabled &&
    document.querySelector('#tabpanel-identity')?.innerText.includes('not a backend receipt')`,
    "same-tab remount lost the hold");
  await cdp.send("Page.navigate",{url:BASE+"?command=1"});
  await waitLearning(`Boolean(document.querySelector('#tab-identity') && window.__qcRestoreLearningFetch)`,
    "same-tab reload did not restore the expert command field",120);
  await clickLearning();
  await waitLearning(`[...document.querySelectorAll('#tabpanel-identity button')].find(x=>x.textContent.trim()==='Run Proposal Cycle')?.disabled &&
    document.querySelector('#tabpanel-identity')?.innerText.includes('not a backend receipt')`,
    "same-tab reload lost the hold");
  const heldLayout=[];
  for(const width of [320,390,1440]){
    const height=width===320?568:width===390?844:900;
    await cdp.send("Emulation.setDeviceMetricsOverride",{width,height,mobile:width<500,deviceScaleFactor:1});
    await sleep(160);
    const visible=await cdp.eval(`(() => {
      const panel=document.querySelector('#tabpanel-identity');
      const button=[...panel.querySelectorAll('button')].find(x=>x.textContent.trim()==='Run Proposal Cycle');
      const notice=[...panel.querySelectorAll('[role="status"]')].find(x=>x.textContent.includes('not a backend receipt'));
      if(!button||!notice)return {missing:true};
      button.scrollIntoView({block:'center'});
      const b=button.getBoundingClientRect(),n=notice.getBoundingClientRect();
      const hit=document.elementFromPoint(b.left+b.width/2,b.top+b.height/2);
      return {width:innerWidth,height:innerHeight,disabled:button.disabled,
        buttonReachable:b.width>0&&b.height>0&&b.left>=-1&&b.right<=innerWidth+1&&b.top>=-1&&b.bottom<=innerHeight+1&&button.contains(hit),
        noticeFits:n.left>=-1&&n.right<=innerWidth+1&&notice.scrollWidth<=notice.clientWidth+1,
        noOverlap:(n.top>=b.bottom-1||n.bottom<=b.top+1||n.left>=b.right-1||n.right<=b.left+1),
        noDocumentOverflow:document.documentElement.scrollWidth<=innerWidth+1};
    })()`);
    if(visible.width!==width||visible.height!==height||!visible.disabled||!visible.buttonReachable||
       !visible.noticeFits||!visible.noOverlap||!visible.noDocumentOverflow)
      throw new Error("Held manual-cycle controls clipped or overlapping: "+JSON.stringify(visible));
    heldLayout.push(visible);
  }
  const reloaded=await readLearningCounts();
  if(reloaded.manual!==2||reloaded.credentialHeaders||reloaded.unexpectedMutation||reloaded.badContract)
    throw new Error("Reloaded manual-cycle hold made an unexpected call: "+JSON.stringify(reloaded));
  const manualLearning = {confirmedCalls:confirmedAfter.manual,
    ambiguousCalls:ambiguousAfter.manual-confirmedAfter.manual, getRetryCalls:confirmedBefore.readQueue,
    noStateRefreshAfterSubmission:true,remountHold:true,reloadHold:true,heldLayout,
    actualBackendCalls:0,credentialHeaders:0,scope:"Chrome UI with synthetic fetch; no server cycle executed."};
  // Clean only this isolated browser fixture; no application storage changes in a live user session.
  await cdp.eval(`window.__qcRestoreLearningFetch?.();
    for(const k of Object.keys(sessionStorage))if(k.startsWith("qc.manual-proposal-cycle:")||k.startsWith("qc.fixture.manual-learning"))sessionStorage.removeItem(k);
    true`);
  await cdp.send("Page.removeScriptToEvaluateOnNewDocument",{identifier:learningInit.identifier});
  // Mounted conversation controls, isolated fictional API responses only.
  // Previous fixture left the actual API host blocked at CDP network level.
  // All synthetic subjects, transcripts, keys and pending deliveries live only
  // in this temporary test page; no real credential or service request.
  const conversationFixture = `(() => {
    const original=window.fetch.bind(window);
    const acceptedKeys=new Set(["fictional-memory-fixture-A","fictional-memory-fixture-B",
      "fictional-memory-fixture-C","fictional-memory-fixture-D"]);
    const p={posts:[],gets:[],bySubject:new Map(),holdPost:false,holdGet:false,
      pendingPost:null,pendingGet:null,failGet:false,bad:0,unexpectedMutation:0,externalBlocked:0};
    window.__qcConversationFixture=p;
    window.__qcRestoreConversationFetch=()=>{window.fetch=original;delete window.__qcConversationFixture;delete window.__qcRestoreConversationFetch;};
    const json=(value,status=200)=>new Response(JSON.stringify(value),{status,headers:{"Content-Type":"application/json"}});
    const textReply=value=>({reply:"Fixture reply "+value,engine:"fixture:local",memories_added:[{key:"siem",value}]});
    window.fetch=async(input,init={})=>{
      const u=new URL(typeof input==="string"?input:input.url,location.href);
      const method=(init.method||input.method||"GET").toUpperCase();
      if(!u.pathname.includes("/api/")&&!u.pathname.endsWith("/healthz")){
        if(u.origin===location.origin)return original(input,init);
        p.externalBlocked++;return json({error:"fixture blocked external URL"},403);
      }
      const headers=new Headers(init.headers||{}),key=headers.get("X-QC-API-Key");
      if((key&&!acceptedKeys.has(key))||headers.has("X-QC-Admin-Key")){p.bad++;return json({error:"fixture denied credential"},403);}
      if(u.pathname.endsWith("/api/config")&&method==="GET")
        return json({name:"Fixture QC",persona:"Fictional",welcome_message:"Fixture welcome",capabilities:["fixture"]});
      if(u.pathname.endsWith("/api/chat/")&&method==="POST"){
        let b;
        try{b=JSON.parse(init.body);}catch{p.bad++;return json({error:"invalid fixture body"},400);}
        const value=typeof b.message==="string"?b.message.split(" ").at(-1):"";
        if(!acceptedKeys.has(key)||typeof b.user_id!=="string"||typeof b.session_id!=="string"||
           !b.user_id.startsWith("usr-")||!b.session_id.startsWith("ses-")||init.redirect==="follow"||
           !["Amber","Blue","Violet","Cobalt","LatePostClear","LatePostSave","Gold"].includes(value)){
          p.bad++;return json({error:"invalid fixture contract"},400);
        }
        p.posts.push({subject:b.user_id,session:b.session_id,value,key});
        p.bySubject.set(b.user_id,value);
        if(p.holdPost){
          p.holdPost=false;
          return new Promise(resolve=>{p.pendingPost=()=>{p.pendingPost=null;resolve(json(textReply(value)));};});
        }
        return json(textReply(value));
      }
      if(u.pathname.endsWith("/api/chat/memories")&&method==="GET"){
        const subject=u.searchParams.get("user_id");
        if(!acceptedKeys.has(key)||!subject||!subject.startsWith("usr-")||!p.bySubject.has(subject)){
          p.bad++;return json({error:"fixture denied memory subject"},403);
        }
        p.gets.push({subject,key});
        const value=p.bySubject.get(subject),response=json({memories:[{key:"siem",value,source:"fictional",confidence:1}]});
        if(p.failGet)return json({error:"fixture unavailable"},403);
        if(p.holdGet){
          p.holdGet=false;
          return new Promise(resolve=>{p.pendingGet=()=>{p.pendingGet=null;resolve(response);};});
        }
        return response;
      }
      if(method!=="GET"){p.unexpectedMutation++;return json({error:"unexpected fixture mutation"},403);}
      // Other dashboard calls are synthetic denied reads, not observed live data.
      return json({error:"only fictional conversation endpoints are available"},401);
    };
  })();`;
  await cdp.eval(conversationFixture);
  let actualConversationNetworkRequests=0;
  const conversationNetworkObserver=({data})=>{
    const e=JSON.parse(data);
    if(e.method!=="Network.requestWillBeSent")return;
    const url=new URL(e.params.request.url);
    if(url.hostname==="qc.tamerian-materials.com"||
       ((url.hostname==="localhost"||url.hostname==="127.0.0.1")&&url.port==="5000")||
       url.pathname.includes("/api/"))actualConversationNetworkRequests++;
  };
  cdp.ws.addEventListener("message",conversationNetworkObserver);
  const waitConversation=async(expression,label,attempts=80)=>{
    for(let i=0;i<attempts;i++){if(await cdp.eval(expression))return;await sleep(100);}
    throw new Error("Conversation browser fixture: "+label);
  };
  const conversationState=()=>cdp.eval(`(() => {
    const p=window.__qcConversationFixture,panel=document.querySelector('#tabpanel-qc');
    return {posts:p.posts,gets:p.gets,bad:p.bad,unexpectedMutation:p.unexpectedMutation,
      pendingPost:Boolean(p.pendingPost),pendingGet:Boolean(p.pendingGet),
      rows:[...panel.querySelectorAll('[data-testid="qc-active-memory-row"]')].map(x=>x.textContent),
      status:panel.querySelector('[data-testid="qc-memory-status"]')?.innerText||"",
      transcript:panel.querySelector('[role="log"]')?.innerText||"",
      sendDisabled:panel.querySelector('button[aria-label="Send message"]')?.disabled,
      inputDisabled:panel.querySelector('textarea[aria-label="Message Queen Califia"]')?.disabled};
  })()`);
  const openConversation=async()=>{
    await cdp.eval(`document.querySelector('#tab-qc').click(); true`);
    await waitConversation(`Boolean(document.querySelector('#tabpanel-qc [data-testid="qc-memory-status"]'))`,"console not mounted");
  };
  const enterFixtureKey=async suffix=>{
    await cdp.eval(`(() => {
      const field=document.querySelector('[data-testid="qc-auth-api-key"]');
      if(!field)document.querySelector('button[title="Enter backend API and admin keys"]')?.click();
      return true;
    })()`);
    // The no-auth dashboard normally displays the key form. Button label
    // fallback opens it if it was collapsed during the previous test.
    if(!await cdp.eval(`Boolean(document.querySelector('[data-testid="qc-auth-api-key"]'))`)){
      await cdp.eval(`[...document.querySelectorAll('button')].find(b=>b.textContent.trim()==='Enter Keys')?.click(); true`);
    }
    await waitConversation(`Boolean(document.querySelector('[data-testid="qc-auth-api-key"]'))`,"key input unavailable");
    await cdp.eval(`(() => {const f=document.querySelector('[data-testid="qc-auth-api-key"]');f.focus();f.select();return true;})()`);
    const key="fictional-memory-fixture-"+suffix;
    await cdp.send("Input.insertText",{text:key});
    await waitConversation(`document.querySelector('[data-testid="qc-auth-api-key"]')?.value===${JSON.stringify(key)}`,"fictional key input not updated");
    await cdp.eval(`document.querySelector('[data-testid="qc-auth-save"]').click(); true`);
    await waitConversation(`document.querySelector('#tabpanel-qc textarea')?.disabled===false &&
      document.querySelector('#tabpanel-qc [data-testid="qc-memory-status"]')?.innerText.includes('until a conversation response is confirmed')`,
      "saved-key epoch did not become a fresh temporary scope");
  };
  const clearFixtureKey=async()=>{
    await cdp.eval(`[...document.querySelectorAll('button')].find(b=>b.textContent.trim()==='Clear')?.click(); true`);
    await waitConversation(`document.querySelector('#tabpanel-qc textarea')?.disabled===true &&
      document.querySelector('#tabpanel-qc [data-testid="qc-memory-status"]')?.innerText.includes('without a saved API credential') &&
      document.querySelector('[data-testid="qc-auth-api-key"]')?.value===""`,"cleared-key epoch did not disable old scope");
  };
  const typeConversation=async value=>{
    await waitConversation(`document.querySelector('#tabpanel-qc textarea')?.disabled===false`,"input unavailable before test send");
    await cdp.eval(`(() => {const f=document.querySelector('#tabpanel-qc textarea');f.focus();f.select();return true;})()`);
    await cdp.send("Input.insertText",{text:"Fixture "+value});
    await waitConversation(`document.querySelector('#tabpanel-qc textarea')?.value===${JSON.stringify("Fixture "+value)} &&
      document.querySelector('#tabpanel-qc button[aria-label="Send message"]')?.disabled===false`,"fixture input did not arm send");
    await cdp.eval(`document.querySelector('#tabpanel-qc button[aria-label="Send message"]').click(); true`);
  };
  const waitActive=async value=>{
    await waitConversation(`(() => {
      const rows=[...document.querySelectorAll('#tabpanel-qc [data-testid="qc-active-memory-row"]')];
      return rows.length===1&&rows[0].textContent.includes(${JSON.stringify(value)})&&
        document.querySelector('#tabpanel-qc [data-testid="qc-memory-status"]')?.innerText.includes('Last confirmed backend snapshot');
    })()`,"newest active projection missing or duplicate");
  };
  const refreshConversation=()=>cdp.eval(`[...document.querySelectorAll('#tabpanel-qc button')].find(b=>b.textContent.trim()==='Refresh active memories').click(); true`);
  const requireCleanEpoch=state=>{
    if(state.rows.length||/Fixture reply|Fixture Amber|Fixture Blue|LatePost/i.test(state.transcript))
      throw new Error("Credential epoch exposed retired data: "+JSON.stringify({rows:state.rows,transcript:state.transcript}));
  };
  await openConversation();
  let cv=await conversationState();
  if(cv.posts.length||cv.gets.length||!cv.inputDisabled||cv.rows.length)throw new Error("Unauthenticated console attempted conversation memory");
  await enterFixtureKey("A");
  cv=await conversationState();
  if(cv.posts.length||cv.gets.length||cv.rows.length)throw new Error("Saving an unconfirmed credential exposed memory");
  await cdp.eval("window.__qcConversationFixture.holdPost=true; true");
  await typeConversation("Amber");
  await waitConversation("Boolean(window.__qcConversationFixture.pendingPost)","first synthetic POST did not become pending");
  cv=await conversationState();
  if(cv.posts.length!==1||cv.gets.length||cv.rows.length)throw new Error("Unconfirmed response initiated memory GET");
  await cdp.eval("window.__qcConversationFixture.pendingPost(); true");
  await waitActive("Amber");
  await typeConversation("Blue");await waitActive("Blue");
  await typeConversation("Amber");await waitActive("Amber");
  const chronology=await conversationState();
  const originalScope=chronology.posts[0];
  if(chronology.posts.length!==3||chronology.gets.length!==3||
     chronology.posts.some(x=>x.subject!==originalScope.subject||x.session!==originalScope.session)||
     chronology.gets.some(x=>x.subject!==originalScope.subject)||chronology.rows.length!==1)
    throw new Error("A→B→A authoritative chronology/scope failed");

  await cdp.eval("window.__qcConversationFixture.failGet=true; true");
  await refreshConversation();
  await waitConversation(`document.querySelector('#tabpanel-qc [data-testid="qc-memory-status"]')?.innerText.includes('Prior rows are hidden because') &&
    !document.querySelector('#tabpanel-qc [data-testid="qc-active-memory-row"]')`,"failed memory GET exposed a stale row");
  await cdp.eval("window.__qcConversationFixture.failGet=false; true");
  await refreshConversation();await waitActive("Amber");
  const beforeRemount=await conversationState();
  await cdp.eval(`document.querySelector('#tab-research').click(); true`);
  await waitConversation(`Boolean(document.querySelector('#tabpanel-research'))`,"console did not detach");
  await openConversation();await waitActive("Amber");
  const afterRemount=await conversationState();
  if(afterRemount.transcript!==beforeRemount.transcript||afterRemount.posts.length!==3||
     afterRemount.gets.length!==beforeRemount.gets.length+1||
     afterRemount.gets.at(-1).subject!==originalScope.subject)
    throw new Error("Same-epoch tab remount did not preserve the actual conversation");

  // Save rotates away from a deferred old GET; no old row may return.
  await cdp.eval("window.__qcConversationFixture.holdGet=true; true");
  await refreshConversation();
  await waitConversation("Boolean(window.__qcConversationFixture.pendingGet)","old synthetic GET did not become pending");
  await enterFixtureKey("B");
  requireCleanEpoch(await conversationState());
  await cdp.eval("window.__qcConversationFixture.pendingGet(); true");
  await sleep(150);
  requireCleanEpoch(await conversationState());
  await typeConversation("Violet");await waitActive("Violet");
  const second=await conversationState(), secondScope=second.posts.at(-1);
  if(secondScope.subject===originalScope.subject||secondScope.session===originalScope.session||
     second.gets.at(-1).subject!==secondScope.subject)
    throw new Error("Save failed to rotate subject/session");

  // Clear rotates away from a deferred old POST; no old reply or follow-on GET.
  await cdp.eval("window.__qcConversationFixture.holdPost=true; true");
  await typeConversation("LatePostClear");
  await waitConversation("Boolean(window.__qcConversationFixture.pendingPost)","old POST did not become pending");
  const beforeClear=await conversationState();
  await clearFixtureKey();requireCleanEpoch(await conversationState());
  await cdp.eval("window.__qcConversationFixture.pendingPost(); true");
  await sleep(150);
  const afterClear=await conversationState();
  requireCleanEpoch(afterClear);
  if(afterClear.gets.length!==beforeClear.gets.length)throw new Error("Retired POST initiated memory GET after Clear");

  // Exercise Save with a pending POST as well, then Clear with a pending GET.
  await enterFixtureKey("C");await typeConversation("Cobalt");await waitActive("Cobalt");
  await cdp.eval("window.__qcConversationFixture.holdPost=true; true");
  await typeConversation("LatePostSave");
  await waitConversation("Boolean(window.__qcConversationFixture.pendingPost)","Save-race POST did not become pending");
  const beforeSavePost=await conversationState();
  await enterFixtureKey("D");requireCleanEpoch(await conversationState());
  await cdp.eval("window.__qcConversationFixture.pendingPost(); true");await sleep(150);
  const afterSavePost=await conversationState();requireCleanEpoch(afterSavePost);
  if(afterSavePost.gets.length!==beforeSavePost.gets.length)throw new Error("Retired POST initiated memory GET after Save");
  await typeConversation("Gold");await waitActive("Gold");
  const finalScope=await conversationState();
  const scopes=finalScope.posts.filter(x=>["Amber","Violet","Cobalt","Gold"].includes(x.value));
  if(new Set(scopes.map(x=>x.subject)).size!==4||new Set(scopes.map(x=>x.session)).size!==4)
    throw new Error("Credential epochs reused a temporary subject/session");

  // With an active authoritative snapshot, verify actual console controls and
  // memory status can be reached without horizontal clipping or overlap.
  const memoryLayout=[];
  for(const width of [320,390,1440]){
    const height=width===320?568:width===390?844:900;
    await cdp.send("Emulation.setDeviceMetricsOverride",{width,height,mobile:width<500,deviceScaleFactor:1});
    await sleep(160);
    const result=await cdp.eval(`(() => {
      const panel=document.querySelector('#tabpanel-qc'),status=panel.querySelector('[data-testid="qc-memory-status"]');
      const row=panel.querySelector('[data-testid="qc-active-memory-row"]');
      const controls=[panel.querySelector('textarea'),panel.querySelector('button[aria-label="Send message"]'),
        [...panel.querySelectorAll('button')].find(b=>b.textContent.trim()==='Refresh active memories'),
        ...panel.querySelectorAll('button[aria-pressed]')];
      if(!status||!row||controls.some(x=>!x))return {missing:true};
      const check=element=>{
        element.scrollIntoView({block:"center",behavior:"instant"});
        const r=element.getBoundingClientRect(),hit=document.elementFromPoint(r.left+r.width/2,r.top+r.height/2);
        return r.width>0&&r.height>0&&r.left>=-1&&r.right<=innerWidth+1&&r.top>=-1&&r.bottom<=innerHeight+1&&element.contains(hit);
      };
      const fits=controls.map(check);
      const n=status.getBoundingClientRect(),m=row.getBoundingClientRect();
      const nr=controls[2].getBoundingClientRect();
      return {width:innerWidth,height:innerHeight,controls:fits,
        statusFits:n.left>=-1&&n.right<=innerWidth+1&&status.scrollWidth<=status.clientWidth+1,
        rowFits:m.left>=-1&&m.right<=innerWidth+1&&row.scrollWidth<=row.clientWidth+1,
        noOverlap:n.bottom<=nr.top+1&&nr.bottom<=m.top+1,
        noDocumentOverflow:document.documentElement.scrollWidth<=innerWidth+1};
    })()`);
    if(result.width!==width||result.height!==height||!result.controls?.every(Boolean)||!result.statusFits||!result.rowFits||
       !result.noOverlap||!result.noDocumentOverflow)
      throw new Error("Mounted conversation controls clipped or overlapping: "+JSON.stringify(result));
    memoryLayout.push(result);
  }
  await cdp.eval("window.__qcConversationFixture.holdGet=true; true");
  await refreshConversation();
  await waitConversation("Boolean(window.__qcConversationFixture.pendingGet)","Clear-race GET did not become pending");
  await clearFixtureKey();requireCleanEpoch(await conversationState());
  await cdp.eval("window.__qcConversationFixture.pendingGet(); true");await sleep(150);
  const finalConversation=await conversationState();requireCleanEpoch(finalConversation);
  if(finalConversation.bad||finalConversation.unexpectedMutation||actualConversationNetworkRequests||
     !await cdp.eval(`[localStorage,sessionStorage].every(storage=>[...Object.keys(storage)].every(k=>!(storage.getItem(k)||"").includes("fictional-memory-fixture")))`))
    throw new Error("Fictional conversation fixture attempted an unexpected operation or retained a credential");
  const conversationMemory={noGETBeforeConfirmed:true,chronology:["Amber","Blue","Amber"],oneNewestRow:true,
    failedGETHidesPrior:true,sameEpochRemount:true,saveRotatesGET:true,clearRotatesPOST:true,saveRotatesPOST:true,clearRotatesGET:true,
    distinctTemporaryScopes:4,lateScopeResponsesIgnored:true,memoryLayout,
    actualBackendCalls:actualConversationNetworkRequests,unexpectedMutations:finalConversation.unexpectedMutation,
    storedCredentials:false,scope:"Mounted Chrome UI with synthetic fetch and fictional saved keys; HTTP success under a saved credential is not principal binding or an independent server receipt."};
  await cdp.eval("window.__qcRestoreConversationFetch(); true");
  cdp.ws.removeEventListener("message",conversationNetworkObserver);


  // Mounted bounded-proof receipts: exact fictional authenticated route exemplar.
  // Only the dates are moved to the isolated browser clock. The reported source
  // and review digest remain opaque; the fixture does not claim signatures or
  // source review. Never fetch the fictional citation.
  const proofExemplars = {"approved":{"message":"Evidence path: Atlas Building | located_in | located_in | part_of","response":{"engine":"local:specialists:evidence","inference":{"actual_model":null,"actual_provider":"local_specialists","configured":false,"fallback_reason":"bounded_specialist","reason":"synthetic proof","requested_model":null,"requested_provider":"fixture","resolved_model":null,"resolved_provider":"local_symbolic_core"},"latency_ms":2,"memories_added":[],"mode":"research","proof":{"kind":"reviewed_relation_path","links":[{"object":"Azure City","records":[{"record_id":"r1","reviewed_source":{"bundle_sha256":"8b7a6721552ccc7dd85945d9355a40ba295c18584f19ea5b2e4963f9a02f4166","evidence_end":37,"evidence_start":0,"expires_at":"2026-12-30T18:11:55.315658+00:00","fact_sha256":"d3e4be075d7a54813c0fa6870de1053520165d9867c9a024c9991cc75016e06f","record_id":"r1","review_digest":"481025d4232b6cedd50d36657672faff2b6001dc24174a3414d14ea8204fb970","review_id":"9295035f87854d708a678ad78e1be7cc","reviewed_at":"2026-12-30T18:00:55.315658+00:00","source_id":"source1","source_sha256":"41825cb29d81d9ff255a5c1522c13efb664f369420b464f586b71135f151fb92","source_url":"https://example.invalid/fixture/1"},"sha256":"d3e4be075d7a54813c0fa6870de1053520165d9867c9a024c9991cc75016e06f","source_id":"source1"}],"relation":"located_in","subject":"Atlas Building"},{"object":"Ember Region","records":[{"record_id":"r2","reviewed_source":{"bundle_sha256":"8b7a6721552ccc7dd85945d9355a40ba295c18584f19ea5b2e4963f9a02f4166","evidence_end":35,"evidence_start":0,"expires_at":"2026-12-30T18:11:55.315658+00:00","fact_sha256":"992703af26d8291f4dc468f747e91afe36b7311fbc5a4e5466884d83b7d49861","record_id":"r2","review_digest":"161cf08a02792c6e493f544c38df8cd9f9a77c42ce0e2ebc600bda1b0e67522c","review_id":"800a9d3c0bf541f9a0db5b420a883dd1","reviewed_at":"2026-12-30T18:00:55.315658+00:00","source_id":"source2","source_sha256":"0b8644a4bd1b719ad66056585bd5a286a96acc43baecb0c2e08a117629a35c99","source_url":"https://example.invalid/fixture/2"},"sha256":"992703af26d8291f4dc468f747e91afe36b7311fbc5a4e5466884d83b7d49861","source_id":"source2"}],"relation":"located_in","subject":"Azure City"},{"object":"Fictional Union","records":[{"record_id":"r3","reviewed_source":{"bundle_sha256":"8b7a6721552ccc7dd85945d9355a40ba295c18584f19ea5b2e4963f9a02f4166","evidence_end":37,"evidence_start":0,"expires_at":"2026-12-30T18:11:55.315658+00:00","fact_sha256":"2a43d853d5c4877a71281366a1276a0920bbba894127d029180dd20ed7771421","record_id":"r3","review_digest":"ac34483594d9c18658c541508c769e9ddbffe6b9c8ee62001d70e244ebc72e0e","review_id":"1cfe85ba663d40a4b6dbf50c3a16493c","reviewed_at":"2026-12-30T18:00:55.315658+00:00","source_id":"source3","source_sha256":"88b18609059260eb48c8870a82bb176cdd312e4e080020d4b18d5ac11379f8f4","source_url":"https://example.invalid/fixture/3"},"sha256":"2a43d853d5c4877a71281366a1276a0920bbba894127d029180dd20ed7771421","source_id":"source3"}],"relation":"part_of","subject":"Ember Region"}]},"proof_verified":true,"reasoning_trace":[{"specialist":"input_router","status":"matched"},{"specialist":"scope_guard","status":"passed"},{"eligible_records":3,"specialist":"provenance","status":"passed"},{"specialist":"entity_grounding","status":"passed"},{"specialist":"evidence_retrieval","status":"passed"},{"specialist":"conflict_review","status":"passed"},{"specialist":"relation_deduction","status":"passed"},{"specialist":"independent_verification","status":"passed"},{"specialist":"answer_synthesis","status":"rendered"}],"reply":"Reviewed evidence supports: Fictional Union. Sources: source1, source2, source3.","specialist_status":"verified"}},"arithmetic":{"message":"Calculate 0.1 plus 0.2","response":{"engine":"local:specialists:arithmetic","inference":{"actual_model":null,"actual_provider":"local_specialists","configured":false,"fallback_reason":"bounded_specialist","reason":"synthetic proof","requested_model":null,"requested_provider":"fixture","resolved_model":null,"resolved_provider":"local_symbolic_core"},"latency_ms":10,"memories_added":[],"mode":"research","proof":{"denominator":"10","kind":"exact_rational","numerator":"3"},"proof_verified":true,"reasoning_trace":[{"specialist":"input_router","status":"matched"},{"specialist":"scope_guard","status":"passed"},{"specialist":"arithmetic","status":"computed"},{"specialist":"independent_verification","status":"passed"},{"specialist":"answer_synthesis","status":"rendered"}],"reply":"0.1 + 0.2 = 3/10 (exact).","specialist_status":"verified"}},"ordinary":{"message":"Which region contains Atlas Building?","response":{"engine":"local","inference":{"actual_model":null,"actual_provider":"local_symbolic_core","configured":false,"fallback_reason":"synthetic proof","reason":"synthetic proof","requested_model":null,"requested_provider":"fixture","resolved_model":null,"resolved_provider":"local_symbolic_core"},"latency_ms":5,"memories_added":[],"mode":"research","reply":"Ask for a specific research deliverable: snapshot, comparison, or risk framing \u2014 with a symbol or macro series if relevant. I will stay within trusted-source, non-advice guardrails."}},"conditional":{"message":"Which region contains Atlas Building?","response":{"status":"conditional_path_verified","answer_verified":false,"semantic_interpretation_qualified":false,"conditional_proof":{"kind":"reviewed_relation_path","links":[{"subject":"Atlas Building","relation":"located_in","object":"Azure City","records":[{"record_id":"r1","source_id":"source1","sha256":"d3e4be075d7a54813c0fa6870de1053520165d9867c9a024c9991cc75016e06f","reviewed_source":{"record_id":"r1","source_id":"source1","source_url":"https://example.invalid/fixture/1","source_sha256":"41825cb29d81d9ff255a5c1522c13efb664f369420b464f586b71135f151fb92","evidence_start":0,"evidence_end":37,"reviewed_at":"2026-12-30T18:00:55.315658+00:00","expires_at":"2026-12-30T18:11:55.315658+00:00","bundle_sha256":"8b7a6721552ccc7dd85945d9355a40ba295c18584f19ea5b2e4963f9a02f4166","fact_sha256":"d3e4be075d7a54813c0fa6870de1053520165d9867c9a024c9991cc75016e06f","review_id":"9295035f87854d708a678ad78e1be7cc","review_digest":"481025d4232b6cedd50d36657672faff2b6001dc24174a3414d14ea8204fb970"}}]},{"subject":"Azure City","relation":"located_in","object":"Ember Region","records":[{"record_id":"r2","source_id":"source2","sha256":"992703af26d8291f4dc468f747e91afe36b7311fbc5a4e5466884d83b7d49861","reviewed_source":{"record_id":"r2","source_id":"source2","source_url":"https://example.invalid/fixture/2","source_sha256":"0b8644a4bd1b719ad66056585bd5a286a96acc43baecb0c2e08a117629a35c99","evidence_start":0,"evidence_end":35,"reviewed_at":"2026-12-30T18:00:55.315658+00:00","expires_at":"2026-12-30T18:11:55.315658+00:00","bundle_sha256":"8b7a6721552ccc7dd85945d9355a40ba295c18584f19ea5b2e4963f9a02f4166","fact_sha256":"992703af26d8291f4dc468f747e91afe36b7311fbc5a4e5466884d83b7d49861","review_id":"800a9d3c0bf541f9a0db5b420a883dd1","review_digest":"161cf08a02792c6e493f544c38df8cd9f9a77c42ce0e2ebc600bda1b0e67522c"}}]}]},"reply":"Fictional conditional interpretation, not an answer.","memories_added":[]}}};
  const proofFixture = `(() => {
    const exemplars=${JSON.stringify(proofExemplars)};
    const original=window.fetch.bind(window);
    const p={posts:[],gets:0,bad:0,unexpectedMutation:0,external:0,next:"approved",pending:null};
    window.__qcProofFixture=p;
    window.__qcRestoreProofFetch=()=>{window.fetch=original;delete window.__qcProofFixture;delete window.__qcRestoreProofFetch;};
    const json=(v,status=200)=>new Response(JSON.stringify(v),{status,headers:{"Content-Type":"application/json"}});
    const keys=new Set(["fictional-memory-fixture-P","fictional-memory-fixture-Q"]);
    window.fetch=async(input,init={})=>{
      const u=new URL(typeof input==="string"?input:input.url,location.href);
      const method=(init.method||input.method||"GET").toUpperCase();
      if(!u.pathname.includes("/api/")&&!u.pathname.endsWith("/healthz")){
        if(u.origin===location.origin)return original(input,init);
        p.external++;return json({error:"fixture blocked external URL"},403);
      }
      const headers=new Headers(init.headers||{}),key=headers.get("X-QC-API-Key");
      if((key&&!keys.has(key))||headers.has("X-QC-Admin-Key")){p.bad++;return json({error:"fixture denied credential"},403);}
      if(u.pathname.endsWith("/api/config")&&method==="GET")
        return json({name:"Fictional proof fixture",persona:"Fictional",welcome_message:"Fixture welcome",capabilities:["fixture"]});
      if(u.pathname.endsWith("/api/chat/")&&method==="POST"){
        let b;
        try{b=JSON.parse(init.body);}catch{p.bad++;return json({error:"invalid fixture body"},400);}
        const variant=p.next,example=exemplars[variant]||exemplars.approved;
        if(!keys.has(key)||b.message!==example.message||b.mode!=="research"||
            typeof b.user_id!=="string"||!b.user_id.startsWith("usr-")||
            typeof b.session_id!=="string"||!b.session_id.startsWith("ses-")){
          p.bad++;return json({error:"invalid fixture contract"},400);
        }
        const response=structuredClone(example.response);
        response.user_id=b.user_id;response.session_id=b.session_id;
        const now=Date.now(),expires=now+(variant==="expiry"?7000:600000);
        for(const link of response.proof?.links||[])for(const record of link.records){
          record.reviewed_source.reviewed_at=new Date(now-60000).toISOString();
          record.reviewed_source.expires_at=new Date(expires).toISOString();
        }
        if(variant==="tamperedTuple")response.proof.links[0].records[0].sha256="0".repeat(64);
        if(variant==="tamperedAnswer")response.reply="Fictional wrong answer retained, not verified.";
        if(variant==="missing")delete response.proof;
        p.posts.push({variant,subject:b.user_id,session:b.session_id,reply:response.reply,expires});
        if(variant==="late")return new Promise(resolve=>{p.pending=()=>{p.pending=null;resolve(json(response));};});
        return json(response);
      }
      if(u.pathname.endsWith("/api/chat/memories")&&method==="GET"){
        const subject=u.searchParams.get("user_id");
        if(!keys.has(key)||!p.posts.some(x=>x.subject===subject)){p.bad++;return json({error:"fixture denied subject"},403);}
        p.gets++;return json({memories:[]});
      }
      if(method!=="GET"){p.unexpectedMutation++;return json({error:"unexpected fixture mutation"},403);}
      return json({error:"fixture read unavailable"},401);
    };
  })();`;
  await cdp.send("Network.setBlockedURLs",{urls:["*://qc.tamerian-materials.com/*","*://localhost:5000/*","*://127.0.0.1:5000/*","*://example.invalid/*"]});
  await cdp.eval(proofFixture);
  let actualProofNetworkRequests=0;
  const proofObserver=({data})=>{
    const e=JSON.parse(data);
    if(e.method!=="Network.requestWillBeSent")return;
    const u=new URL(e.params.request.url);
    if(u.hostname==="qc.tamerian-materials.com"||u.hostname==="example.invalid"||
       ((u.hostname==="localhost"||u.hostname==="127.0.0.1")&&u.port==="5000")||u.pathname.includes("/api/"))actualProofNetworkRequests++;
  };
  cdp.ws.addEventListener("message",proofObserver);
  const proofSelectResearch=async()=>{
    await cdp.eval(`[...document.querySelectorAll('#tabpanel-qc button')].find(b=>b.textContent.trim()==='Research Companion').click(); true`);
    await waitConversation(`[...document.querySelectorAll('#tabpanel-qc button')].some(b=>b.textContent.trim()==='Research Companion'&&b.getAttribute('aria-pressed')==='true')`,"proof research mode not selected");
  };
  const sendProof=async variant=>{
    const example=proofExemplars[variant]||proofExemplars.approved;
    await cdp.eval(`window.__qcProofFixture.next=${JSON.stringify(variant)}; true`);
    await waitConversation(`document.querySelector('#tabpanel-qc textarea')?.disabled===false`,"proof input unavailable");
    await cdp.eval(`(() => {const f=document.querySelector('#tabpanel-qc textarea');f.focus();f.select();return true;})()`);
    await cdp.send("Input.insertText",{text:example.message});
    await waitConversation(`document.querySelector('#tabpanel-qc textarea')?.value===${JSON.stringify(example.message)}&&document.querySelector('#tabpanel-qc button[aria-label="Send message"]')?.disabled===false`,"proof input not armed");
    await cdp.eval(`document.querySelector('#tabpanel-qc button[aria-label="Send message"]').click(); true`);
  };
  const proofState=()=>cdp.eval(`(() => {
    const p=window.__qcProofFixture,pan=document.querySelector('#tabpanel-qc');
    const receipts=[...pan.querySelectorAll('[data-testid="qc-proof-receipt"]')],r=receipts.at(-1);
    return {count:receipts.length,status:r?.querySelector("strong")?.innerText||"",text:r?.textContent||"",
      ancestor:r?.parentElement?.innerText||"",details:Boolean(r?.querySelector("details")),anchors:r?.querySelectorAll("a").length||0,
      pending:Boolean(p.pending),posts:p.posts,gets:p.gets,bad:p.bad,external:p.external,unexpectedMutation:p.unexpectedMutation,
      log:pan.querySelector('[role="log"]')?.innerText||""};
  })()`);
  const checkProof=async(variant,label,details)=>{
    const before=await proofState();
    await sendProof(variant);
    await waitConversation(`document.querySelectorAll('#tabpanel-qc [data-testid="qc-proof-receipt"]').length===${before.count+1}`,"proof receipt not rendered: "+variant);
    await waitConversation(`document.querySelector('#tabpanel-qc [data-testid="qc-memory-status"]')?.innerText.includes('Last confirmed backend snapshot')`,"proof response did not complete: "+variant);
    const after=await proofState();
    if(after.status!==label||after.details!==details||after.anchors||!after.ancestor.includes(after.posts.at(-1).reply)||after.posts.length!==before.posts.length+1)
      throw new Error("Incorrect rendered receipt: "+variant+" "+JSON.stringify(after));
    return after;
  };
  const consistentLabel="Backend-reported receipt · tuple consistent · source unverified";
  const heldLabel="Proof receipt · held / unverified";
  await openConversation();await enterFixtureKey("P");await proofSelectResearch();
  const positive=await checkProof("approved",consistentLabel,true);
  if(!positive.text.includes("Source snapshot, approval authority, and semantic meaning are held/unverified independently here")||
     !positive.text.includes("not cryptographically authenticated"))throw new Error("Receipt scope warning missing");
  const proofLayout=[];
  for(const width of [320,390,1440]){
    const height=width===320?568:width===390?844:900;
    await cdp.send("Emulation.setDeviceMetricsOverride",{width,height,mobile:width<500,deviceScaleFactor:1});await sleep(160);
    const layout=await cdp.eval(`(() => {
      const r=[...document.querySelectorAll('#tabpanel-qc [data-testid="qc-proof-receipt"]')].at(-1),summary=r.querySelector("summary");
      if(!summary)return {missing:true};
      summary.scrollIntoView({block:"center",behavior:"instant"});
      const box=summary.getBoundingClientRect(),hit=document.elementFromPoint(box.left+box.width/2,box.top+box.height/2);
      const reachable=box.width>0&&box.height>0&&box.left>=-1&&box.right<=innerWidth+1&&box.top>=-1&&box.bottom<=innerHeight+1&&summary.contains(hit);
      if(!r.querySelector("details").open)summary.click();
      const receipt=r.getBoundingClientRect(),children=[...r.querySelectorAll("details div,code")];
      return {width:innerWidth,height:innerHeight,reachable,expanded:r.querySelector("details").open,
        noHorizontalClipping:receipt.left>=-1&&receipt.right<=innerWidth+1&&r.scrollWidth<=r.clientWidth+1&&children.every(e=>{const x=e.getBoundingClientRect();return !x.width||(x.left>=-1&&x.right<=innerWidth+1);}),
        noDocumentOverflow:document.documentElement.scrollWidth<=innerWidth+1,
        visibleProvenance:r.innerText.includes("Reported citation (not fetched): https://example.invalid/fixture/1")&&
          r.innerText.includes("Exact tuple SHA-256: d3e4be075d7a54813c0fa6870de1053520165d9867c9a024c9991cc75016e06f")&&
          r.innerText.includes("Atlas Building → located_in → Azure City")&&r.innerText.includes("Ember Region → part_of → Fictional Union"),
        nonClickable:r.querySelectorAll("a").length===0};
    })()`);
    if(layout.width!==width||layout.height!==height||!layout.reachable||!layout.expanded||!layout.noHorizontalClipping||
       !layout.noDocumentOverflow||!layout.visibleProvenance||!layout.nonClickable)
      throw new Error("Mounted proof provenance layout failed: "+JSON.stringify(layout));
    proofLayout.push(layout);
  }
  for(const variant of ["tamperedTuple","tamperedAnswer","missing","arithmetic","conditional"])await checkProof(variant,heldLabel,false);
  await checkProof("ordinary","Proof receipt · not returned / unverified",false);
  const expiring=await checkProof("expiry",consistentLabel,true);
  await waitConversation(`[...document.querySelectorAll('#tabpanel-qc [data-testid="qc-proof-receipt"]')].at(-1)?.querySelector("strong")?.innerText===${JSON.stringify(heldLabel)}`,"receipt did not expire",130);
  const expired=await proofState();
  if(expired.count!==expiring.count||expired.details||!expired.text.includes("no longer current")||
     !expired.ancestor.includes(expiring.posts.at(-1).reply)||expired.posts.length!==expiring.posts.length)
    throw new Error("Expiry failed to hold original reply without resending");
  await sendProof("late");
  await waitConversation("Boolean(window.__qcProofFixture.pending)","old proof POST not pending");
  const preSave=await proofState();
  await enterFixtureKey("Q");
  await cdp.eval("window.__qcProofFixture.pending(); true");await sleep(180);
  const saved=await proofState();
  if(saved.count||saved.gets!==preSave.gets||saved.log.includes("Reviewed evidence supports"))throw new Error("Retired proof published after Save");
  await proofSelectResearch();await sendProof("late");
  await waitConversation("Boolean(window.__qcProofFixture.pending)","second old proof POST not pending");
  const preClear=await proofState();
  await clearFixtureKey();await cdp.eval("window.__qcProofFixture.pending(); true");await sleep(180);
  const cleared=await proofState();
  if(cleared.count||cleared.gets!==preClear.gets||cleared.log.includes("Reviewed evidence supports")||
     cleared.bad||cleared.external||cleared.unexpectedMutation||actualProofNetworkRequests||
     !await cdp.eval(`[localStorage,sessionStorage].every(storage=>[...Object.keys(storage)].every(k=>!(storage.getItem(k)||"").includes("fictional-memory-fixture")))`))
    throw new Error("Proof fixture exposed stale receipt, attempted external operation, or retained credential");
  const proofReceipt={mountedPositive:true,heldVariants:["tamperedTuple","tamperedAnswer","missing","arithmetic","conditional"],
    ordinaryNotReturned:true,expiredWithoutResend:true,lateAfterSaveHeld:true,lateAfterClearHeld:true,proofLayout,
    actualBackendOrCitationRequests:actualProofNetworkRequests,unexpectedMutations:cleared.unexpectedMutation,storedCredentials:false,
    scope:"Mounted Chrome, synthetic authenticated route exemplar and negative fixtures, exact tuple consistency only; source review, semantic meaning and cryptographic response authenticity unverified."};
  await cdp.eval("window.__qcRestoreProofFetch(); true");
  cdp.ws.removeEventListener("message",proofObserver);

  await cdp.eval(`document.querySelector('button[title="Switch to Simple Mode"]')?.click(); true`);

  await cdp.eval(`document.querySelector('#tab-vulns')?.click(); true`);
  let credentialInputReady = false;
  for (let attempt = 0; attempt < 50; attempt++) {
    credentialInputReady = await cdp.eval(`Boolean(document.querySelector('input[placeholder^="API key (X-QC-API-Key)"]'))`);
    if (credentialInputReady) break;
    await sleep(100);
  }
  if (!credentialInputReady) throw new Error("scanner credential input did not appear");
  await cdp.eval(`(() => {
    const input = document.querySelector('input[placeholder^="API key (X-QC-API-Key)"]');
    input.focus();
  })()`);
  await cdp.send("Input.insertText", { text: "memory-only-test-credential" });
  await sleep(100);
  const credentialsMemoryOnly = await cdp.eval(`(() => {
    const input = document.querySelector('input[placeholder^="API key (X-QC-API-Key)"]');
    return input.value === 'memory-only-test-credential' &&
      [localStorage, sessionStorage].every(storage =>
        storage.getItem('qc_api_key') === null && storage.getItem('qc_admin_key') === null);
  })()`);
  if (!credentialsMemoryOnly) throw new Error("scanner persisted an API credential");

  await cdp.send("Emulation.setEmulatedMedia", {
    features: [{ name: "prefers-reduced-motion", value: "reduce" }],
  });
  await cdp.send("Page.navigate", { url: BASE + "?replay=1#califia" });
  await sleep(1200);
  const reduced = await cdp.eval(`(() => ({
    media: matchMedia('(prefers-reduced-motion: reduce)').matches,
    awakening: document.querySelectorAll('.qc-sovereign-awakening').length,
    scanMotion: getComputedStyle(document.querySelector('.qc-awaken-holo-scan')).animationName,
    command: document.querySelectorAll('[data-qc-command-frame="prestige-v1"]').length,
    controls: document.querySelectorAll('.policy-line .steps button').length,
    classroom: Boolean(document.querySelector('.sovereign-rail a[href="?classroom=1"]')),
    probe: window.__qcAudioProbe,
    transition: window.__qcLayoutProbe,
    overflow: Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth)
  }))()`);
  if (
    !reduced.media ||
    reduced.awakening !== 1 ||
    reduced.scanMotion !== "none" ||
    reduced.command !== 0 ||
    reduced.controls !== 5 ||
    !reduced.classroom ||
    reduced.probe.contexts !== 0 ||
    reduced.probe.oscillators !== 0 ||
    reduced.overflow > 1 ||
    reduced.transition.maxOverflow > 1 ||
    reduced.transition.maxScrollX > 0 ||
    reduced.transition.transformedShell
  ) {
    throw new Error(
      `reduced-motion replay/audio contract failed ${JSON.stringify(reduced)}`,
    );
  }

  // Reduced motion keeps all of the lesson. The awarded threshold is still
  // an invitation to human review, not a permission to take the action.
  await cdp.eval(`document.querySelector('[aria-label="Score"]')?.click(); true`);
  await sleep(300);
  await cdp.eval(`[...document.querySelectorAll('.qc-evidence button')]
    .find(button => button.textContent === '0.92')?.click(); true`);
  let retainedLesson = false;
  for (let attempt = 0; attempt < 45; attempt++) {
    retainedLesson = await cdp.eval(`(() => {
      const art = document.querySelector('.sovereign-art img[data-art-layer="current"]');
      return art?.dataset.artFile === 'califia' && art.naturalWidth > 0 &&
        art.getAnimations().length === 0 &&
        document.querySelector('h1')?.textContent === 'At the threshold' &&
        document.body.innerText.includes('Reaching the threshold does not authorize action.');
    })()`);
    if (retainedLesson) break;
    await sleep(100);
  }
  if (!retainedLesson) throw new Error("reduced motion removed or animated replay content");
  await cdp.eval(`[...document.querySelectorAll('.sovereign-actions button')]
    .find(button => button.textContent.includes('AWAKEN SOVEREIGN INTELLIGENCE'))?.click(); true`);
  await sleep(180);
  await cdp.eval(`[...document.querySelectorAll('.sovereign-actions button')]
    .find(button => button.textContent.includes('ENTER COMMAND FIELD'))?.click(); true`);
  let reducedCommand = false;
  for (let attempt = 0; attempt < 80; attempt++) {
    reducedCommand = await cdp.eval(`(() => {
      const shell = document.querySelector('[data-qc-shell-motion="dashboard"]');
      const probe = window.__qcAudioProbe;
      return Boolean(shell?.querySelector('[data-qc-command-frame="prestige-v1"]')) &&
        !window.__qcLayoutProbe.transformedShell && probe.contexts === 0 && probe.oscillators === 0;
    })()`);
    if (reducedCommand) break;
    await sleep(100);
  }
  if (!reducedCommand) throw new Error("reduced motion did not allow manual, silent command entry");
  reduced.retainedLesson = retainedLesson;
  reduced.manualCommand = reducedCommand;
  await checkExhibition("command",1440,900);

  // Hit-testing first prevents a click from silently scrolling a hidden action
  // into view and masking this regression.
  const worldPortal = [];
  for (const width of [320, 390, 1440]) {
    const mobile = width < 800;
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width, height: mobile ? 844 : 900, mobile, deviceScaleFactor: 1,
    });
    await cdp.send("Emulation.setTouchEmulationEnabled", { enabled: mobile });
    const check = await cdp.eval(`(() => {
      const launcher = document.querySelector('.trai-v5-launcher');
      launcher.focus(); launcher.click();
      const world = document.querySelector('.trai-v5-world[data-world-id="trai"]');
      world.focus({ preventScroll: true }); world.click();
      const dialog = document.querySelector('.trai-v5-dialog[open]');
      const shell = dialog.querySelector('.trai-v5-shell');
      const enter = dialog.querySelector('.trai-v5-head .trai-v5-enter');
      const detail = dialog.querySelector('.trai-v5-detail');
      const alternate = detail.querySelector('.trai-v5-newtab');
      const visible = () => {
        const r = enter.getBoundingClientRect();
        return r.top >= 0 && r.bottom <= innerHeight && r.left >= 0 &&
          r.right <= innerWidth && r.height >= 44 &&
          enter.contains(document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2));
      };
      const beforeScroll = visible();
      shell.scrollTop = shell.scrollHeight;
      return {
        beforeScroll, afterScroll: visible(), width: innerWidth,
        overflow: Math.max(document.documentElement.scrollWidth - innerWidth,
          shell.scrollWidth - shell.clientWidth),
        exactAction: enter.textContent === 'Enter TRAI' &&
          dialog.querySelectorAll('.trai-v5-enter').length === 1,
        focusRetained: document.activeElement === world,
        briefing: detail.querySelector('summary').textContent === 'Brief synopsis',
        newTab: alternate.href === 'https://heruahmose.github.io/trai-portfolio/' &&
          alternate.target === '_blank' && alternate.relList.contains('noopener'),
        samePage: location.pathname === '/QueenCalifia-CyberAI/',
        observatory: dialog.classList.contains('trai-v5-observatory') &&
          dialog.querySelector('.trai-v5-head__kicker').textContent === 'WORLD PORTAL / THE LIVING BLUEPRINT' &&
          dialog.querySelector('#trai-v5-title').textContent === 'The Observatory' &&
          dialog.querySelector('svg[data-portal-scene="trai"]') !== null,
      };
    })()`);
    if (check.width !== width || check.overflow > 1 || !check.beforeScroll ||
        !check.afterScroll || !check.exactAction || !check.focusRetained ||
        !check.briefing || !check.newTab || !check.samePage || !check.observatory) {
      throw new Error(`World Portal at ${width}px: ${JSON.stringify(check)}`);
    }
    await cdp.send("Input.dispatchKeyEvent", {
      type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27,
    });
    await cdp.send("Input.dispatchKeyEvent", {
      type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27,
    });
    const state = await cdp.eval(`(async () => {
      await new Promise(resolve => setTimeout(resolve, 50));
      const dialog = document.querySelector('.trai-v5-dialog');
      const enter = dialog.querySelector('.trai-v5-enter');
      const closed = !dialog.open && enter.getClientRects().length === 0;
      const returned = document.activeElement?.classList.contains('trai-v5-launcher');
      window.TRAIOrganismV5.open('califia');
      const selfHidden = dialog.open && enter.hidden && enter.getClientRects().length === 0;
      dialog.close();
      return { closed, returned, selfHidden };
    })()`);
    if (!state.closed || !state.returned || !state.selfHidden) {
      throw new Error(`World Portal focus at ${width}px: ${JSON.stringify(state)}`);
    }
    worldPortal.push({ width, ...check, ...state });
  }

  const fieldOpenings = [];
  for (const width of [320, 390, 1440]) {
    const mobile = width < 800;
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width, height: mobile ? 844 : 900, mobile, deviceScaleFactor: 1,
    });
    for (const [name, hash, text, target] of [
      ["dispatch", "", "One hundredth changes", ".qc-field-dispatch .qc-choose button"],
      ["workshop", "#workshop", "does not sign the order", "#service"],
    ]) {
      await cdp.send("Page.navigate", { url: BASE + "?classroom=1&surface=" + name + hash });
      const panel = ".qc-field-" + name;
      let ready = false;
      for (let i = 0; i < 80 && !ready; i++) {
        await sleep(100);
        ready = await cdp.eval(`Boolean(document.querySelector(${JSON.stringify(panel + " .qc-field-path")})) && location.hash === ${JSON.stringify(hash)}`);
      }
      if (!ready) throw new Error(`Field opening did not load: ${name} at ${width}px`);
      const check = await cdp.eval(`(async () => {
        const panel = document.querySelector(${JSON.stringify(panel)});
        const step = panel.querySelectorAll('.qc-field-path button')[1];
        const readout = panel.querySelector('.qc-field-readout');
        const initiallyClosed = !readout.textContent.includes(${JSON.stringify(text)});
        const hashAtSection = !location.hash || Math.abs(panel.getBoundingClientRect().top) < 6;
        await panel.querySelector('img').decode();
        step.click();
        await new Promise(resolve => requestAnimationFrame(resolve));
        panel.querySelector('.qc-field-begin').click();
        return {
          initiallyClosed, hashAtSection,
          decoded: panel.querySelector('img').naturalWidth > 0,
          selected: step.getAttribute('aria-pressed') === 'true',
          text: readout.textContent.includes(${JSON.stringify(text)}),
          focus: document.activeElement === document.querySelector(${JSON.stringify(target)}),
          noAnimation: getComputedStyle(readout.querySelector('p')).animationName === 'none',
          silent: window.__qcAudioProbe.contexts === 0 && window.__qcAudioProbe.oscillators === 0,
          noOverflow: document.documentElement.scrollWidth <= innerWidth + 1,
        };
      })()`);
      if (Object.values(check).some(value => value !== true)) {
        throw new Error(`Field opening ${name} at ${width}px: ${JSON.stringify(check)}`);
      }
      fieldOpenings.push({ name, width, ...check });
    }
  }

  for(const width of [320,390]){
    await cdp.send("Emulation.setDeviceMetricsOverride",{width,height:844,mobile:true,deviceScaleFactor:1});
    await cdp.send("Emulation.setTouchEmulationEnabled",{enabled:true});
    await cdp.send("Page.navigate",{url:BASE});
    await sleep(1200);
    curatedGalleryChecks.push(await checkCuratedSequence());
    await checkExhibition("entry",width,844);
    await cdp.send("Page.navigate",{url:BASE+"?replay=1#califia"});
    await sleep(1200);
    await checkExhibition("replay",width,844);
  }

  // High-density hero is verified after all ordinary-DPR exhibitions to avoid cache-biased source selection.
  await cdp.send("Emulation.setDeviceMetricsOverride",{width:1440,height:900,mobile:false,deviceScaleFactor:3});
  await cdp.send("Emulation.setTouchEmulationEnabled",{enabled:false});
  await cdp.send("Page.navigate",{url:BASE});
  await sleep(1200);
  curatedGalleryChecks.push(await checkCuratedSequence(true));
  await checkExhibition("entry",1440,900,true);
  await cdp.send("Emulation.setDeviceMetricsOverride",{width:390,height:844,mobile:true,deviceScaleFactor:1});
  await cdp.send("Emulation.setTouchEmulationEnabled",{enabled:true});

  // This local fixture tests the full React choreography after the authored
  // entry marker is set. The independent canonical intake below verifies URL conditions.
  const portalHtml=(await fs.readFile("dist/index.html","utf8")).replace("</head>",
    '<script>document.documentElement.dataset.traiAuthoredEntry="califia";</script></head>');
  await fs.writeFile(`${ROOT}/QueenCalifia-CyberAI/portal-gallery-test.html`,portalHtml);
  await cdp.send("Emulation.setEmulatedMedia",{features:[{name:"prefers-reduced-motion",value:"no-preference"}]});
  await cdp.send("Page.navigate",{url:BASE+"portal-gallery-test.html"});
  const portalGalleryCheck=[];
  for(let attempt=0;attempt<160;attempt++){
    const current=await cdp.eval(`(() => {
      const img=document.querySelector('.qc-classic-picture img[data-art-layer="current"]');
      return img?.complete&&img.naturalWidth>0?{file:img.dataset.artFile,sound:document.querySelector('[data-qc-sound]')?.dataset.qcSound}:null;
    })()`);
    if(current&&portalGalleryCheck.at(-1)?.file!==current.file)portalGalleryCheck.push(current);
    if(current?.file==="califia")break;
    await sleep(100);
  }
  if(portalGalleryCheck.map(x=>x.file).join(",")!=="crown,sovereign-core,evidence-weave,authority-gate,califia"||
    portalGalleryCheck.some(x=>x.sound!=="off"))throw new Error("Five-scene portal sequence "+JSON.stringify(portalGalleryCheck));

  // Navigation intake is tested in Chromium against the built entry HTML.
  // Intercept only the known fixture documents; never fetch an input URL server-side.
  const canonical = "https://heruahmose.github.io/QueenCalifia-CyberAI/";
  const query = "?trai_v=5.2&trai_from=trai&trai_to=califia&trai_tx=abc123";
  const rejected = [
    canonical, canonical + query + "#ridge", canonical + query + "&replay=1",
    canonical + query + "&classroom=1", canonical + query + "&trai_tx=duplicate",
    canonical + query.replace("trai_from=trai", "trai_from=califia"),
    canonical + query.replace("trai_from=trai", "trai_from=unknown"),
    canonical + query.replace("5.2", "5"), canonical + query.replace("abc123", "abc_123"),
    canonical + query.replace("abc123", "x".repeat(21)),
    canonical + "index.html" + query,
    "https://example.github.io/QueenCalifia-CyberAI/" + query,
  ];
  const fixtures = new Set([canonical + query, canonical + query.replace("abc123", "abc124"),
    ...rejected.map(href => href.split("#")[0])]);
  const fixtureBody = (await fs.readFile("dist/index.html")).toString("base64");
  let interceptError;
  const intercept = ({ data }) => {
    const event = JSON.parse(data);
    if (event.method !== "Fetch.requestPaused") return;
    const { requestId, request, resourceType } = event.params;
    if (resourceType === "Document" && fixtures.has(request.url)) {
      void cdp.send("Fetch.fulfillRequest", {
        requestId,
        responseCode: 200,
        responseHeaders: [
          { name: "Content-Type", value: "text/html; charset=utf-8" },
          // Block fixture subresources at the browser boundary. Only the
          // built document's authored inline intake is under test here.
          { name: "Content-Security-Policy", value: "default-src 'none'; script-src 'unsafe-inline'; base-uri 'none'" },
        ],
        body: fixtureBody,
      }).catch(error => { interceptError = error; });
    } else {
      void cdp.send("Fetch.failRequest", { requestId, errorReason: "BlockedByClient" })
        .catch(error => { interceptError = error; });
    }
  };
  cdp.ws.addEventListener("message", intercept);
  await cdp.send("Fetch.enable", { patterns: [{ urlPattern: "*", resourceType: "Document" }] });
  await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: `
    if (!history.state?.retained) {
      const previous = new URL(location.href).searchParams.get("trai_tx") === "abc124"
        ? { qcPortalOpening: "trai:abc123" } : {};
      history.replaceState({ retained: true, ...previous }, "");
    }
  ` });
  async function checkPortalIntake(href, expected, reload = false) {
    // The fragment-only case must load a new document, not mutate the previous URL.
    if (!reload) await cdp.send("Page.navigate", { url: "about:blank" });
    let loaded;
    const onLoad = ({ data }) => {
      if (JSON.parse(data).method === "Page.loadEventFired") loaded = true;
    };
    if (!reload) {
      for (let attempt = 0; attempt < 40; attempt++) {
        try { if (await cdp.eval("location.href") === "about:blank") break; }
        catch {}
        await sleep(25);
      }
    }
    cdp.ws.addEventListener("message", onLoad);
    try {
      if (reload) await cdp.send("Page.reload");
      else await cdp.send("Page.navigate", { url: href });
      for (let attempt = 0; attempt < 100; attempt++) {
        if (interceptError) throw interceptError;
        if (loaded) {
          const actual = await cdp.eval(`({
            href: location.href,
            opening: document.documentElement.dataset.traiAuthoredEntry || null,
            retained: history.state?.retained === true
          })`);
          if (actual.href !== href || !actual.retained || actual.opening !== expected)
            throw new Error(`Portal intake fixture: ${JSON.stringify(actual)}`);
          return;
        }
        await sleep(25);
      }
      throw new Error("Portal intake fixture did not load");
    } finally {
      cdp.ws.removeEventListener("message", onLoad);
    }
  }
  await cdp.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "no-preference" }] });
  await checkPortalIntake(canonical + query, "califia");
  await checkPortalIntake(canonical + query, null, true);
  await checkPortalIntake(canonical + query.replace("abc123", "abc124"), "califia");
  for (const href of rejected) await checkPortalIntake(href, null);
  await cdp.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] });
  await checkPortalIntake(canonical + query, null);
  await cdp.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "no-preference" }] });
  await cdp.send("Page.addScriptToEvaluateOnNewDocument", {
    source: 'history.replaceState = () => { throw new Error("History unavailable"); };',
  });
  await checkPortalIntake(canonical + query, null);
  await cdp.send("Fetch.disable");
  cdp.ws.removeEventListener("message", intercept);
  const portalIntake = { recognized: true, sameEntryIgnored: true, nextEntryRecognized: true,
    retainedHistoryAndUrl: true, rejected: rejected.length, reduced: true, historyFailure: true };

  const report = {
    exhibitionChecks,
    curatedGalleryChecks,
    initial,
    motion: { before: scanTopDuring, after: scanTopAfter },
    afterAwaken,
    enabled,
    muted: { before: mutedBefore, after: mutedAfter },
    layout,
    unauthenticatedPosture,
    unauthenticatedDataTabs,
    rapidTabSwitch,
    manualLearning,
    conversationMemory,
    proofReceipt,
    credentials: { legacyCredentialsCleared, credentialsMemoryOnly },
    reduced,
    worldPortal,
    fieldOpenings,
    portalIntake,
    portalGalleryCheck,
    failures: 0,
  };
  await fs.writeFile(
    "qc-experience-audit.json",
    JSON.stringify(report, null, 2),
  );
  console.log("QC_EXPERIENCE_AUDIO=PASS");
  console.log(JSON.stringify(report));
} finally {
  cdp?.close();
  if (!server.killed) server.kill("SIGTERM");
}
