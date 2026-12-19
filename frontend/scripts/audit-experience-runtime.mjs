import { spawn } from "node:child_process";
import fs from "node:fs/promises";

const PORT = 4189;
const ROOT = "/tmp/qc-experience-pages";
const BASE = `http://127.0.0.1:${PORT}/QueenCalifia-CyberAI/`;
const CDP_HTTP = "http://127.0.0.1:9239";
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

await fs.rm(ROOT, { recursive: true, force: true });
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
    initial,
    motion: { before: scanTopDuring, after: scanTopAfter },
    afterAwaken,
    enabled,
    muted: { before: mutedBefore, after: mutedAfter },
    layout,
    credentials: { legacyCredentialsCleared, credentialsMemoryOnly },
    reduced,
    worldPortal,
    fieldOpenings,
    portalIntake,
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
