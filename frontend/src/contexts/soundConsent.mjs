// Consent is scoped to one mounted page, never inherited from localStorage.
// The controller calls an injected existing engine; it never creates audio.
export function clearLegacySoundPreference(storage) {
  try {
    storage?.removeItem("qc_audio_enabled");
  } catch {
    // Denied storage must not change the default-off state.
  }
}

export function createPageSoundConsent(engine) {
  let enabled = false;

  const stop = () => {
    // No engine initialization on default-off disposal.
    if (!enabled) return false;
    enabled = false;
    try { engine.setMasterVolume(0); } catch {}
    try { engine.stopAmbient(); } catch {}
    return false;
  };

  return {
    enabled: () => enabled,
    toggle() {
      if (enabled) return stop();
      enabled = true;
      // Only a current explicit toggle enables existing playback hooks.
      try {
        engine.setMasterVolume(0.3);
        engine.startAmbient();
        engine.playSound("button_click");
        return true;
      } catch {
        // Unsupported or unavailable audio fails back to off.
        return stop();
      }
    },
    play(type) {
      if (!enabled) return;
      try { engine.playSound(type); } catch { stop(); }
    },
    dispose: stop,
  };
}
