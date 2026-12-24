/**
 * Queen Califia CyberAI — page-session sound consent
 * Sound must be explicitly enabled in the current page.
 */
import React, { createContext, useContext, useState, useCallback, useEffect, useRef } from "react";
import { playSound, setMasterVolume, startAmbient, stopAmbient } from "../lib/SoundEngine.js";
import { clearLegacySoundPreference, createPageSoundConsent } from "./soundConsent.mjs";

const SoundContext = createContext({
  enabled: false,
  toggle: () => {},
  play: () => {},
});

export function SoundProvider({ children }) {
  const controller = useRef(null);
  if (controller.current === null) {
    controller.current = createPageSoundConsent({ playSound, setMasterVolume, startAmbient, stopAmbient });
  }
  const [enabled, setEnabled] = useState(false);

  useEffect(() => {
    // Discard obsolete persistent permission. Accessing storage can itself throw.
    try { clearLegacySoundPreference(window.localStorage); } catch {}
    return () => controller.current.dispose();
  }, []);

  // Keep side effects outside a React state updater; the controller synchronously
  // observes revocation even if another callback holds an older render closure.
  const toggle = useCallback(() => setEnabled(controller.current.toggle()), []);
  const play = useCallback((type) => {
    controller.current.play(type);
    setEnabled(controller.current.enabled());
  }, []);

  return (
    <SoundContext.Provider value={{ enabled, toggle, play }}>
      {children}
    </SoundContext.Provider>
  );
}

export function useSound() {
  return useContext(SoundContext);
}
