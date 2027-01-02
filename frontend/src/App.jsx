import React, { Suspense, lazy, useCallback, useEffect, useState } from "react";
import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import SovereignAwakening from "./components/SovereignAwakening.jsx";
import SovereignCommandFrame from "./components/SovereignCommandFrame.jsx";
import SovereignFilm from "./components/SovereignFilm.jsx";
import { SoundProvider } from "./contexts/SoundContext.jsx";

const PolicyClassroom = lazy(() => import("./components/PolicyClassroom.jsx"));
const loadDashboard = () =>
  import("./QueenCalifia_Unified_Command_Dashboard.jsx");
const loadLegacy = () => import("./AppLegacy.jsx");
const loadTrainingConsole = () => import("./panels/QCTrainingConsole.jsx");

const QueenCalifiaUnifiedCommandDashboard = lazy(loadDashboard);
const AppLegacy = lazy(loadLegacy);
const QCTrainingConsole = lazy(loadTrainingConsole);

function ShellLoading({ label = "Linking sovereign systems..." }) {
  const reduce = !!useReducedMotion();
  return (
    <motion.div
      initial={reduce ? false : { opacity: 0 }}
      animate={{ opacity: 1 }}
      exit={{ opacity: 0 }}
      style={{
        minHeight: "100vh",
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        justifyContent: "center",
        gap: 18,
        background:
          "radial-gradient(circle at 50% 43%, rgba(212,175,55,0.08), transparent 24%), radial-gradient(circle at center, rgba(14,116,144,0.08) 0%, #020407 58%)",
        color: "#dce5f3",
        fontFamily: "'DM Sans', system-ui, sans-serif",
      }}
    >
      <div style={{ width: 132, height: 132, position: "relative" }}>
        <motion.div
          style={{
            position: "absolute",
            inset: 0,
            borderRadius: "50%",
            border: "1px solid rgba(212,175,55,.28)",
          }}
          animate={reduce ? {} : { rotate: 360 }}
          transition={{ duration: 16, repeat: Infinity, ease: "linear" }}
        />
        <motion.div
          style={{
            position: "absolute",
            inset: 16,
            borderRadius: "50%",
            border: "1px dashed rgba(125,211,252,.28)",
          }}
          animate={reduce ? {} : { rotate: -360 }}
          transition={{ duration: 12, repeat: Infinity, ease: "linear" }}
        />
        <div
          style={{
            position: "absolute",
            inset: 42,
            display: "grid",
            placeItems: "center",
            borderRadius: "50%",
            background: "#050910",
            border: "1px solid rgba(212,175,55,.26)",
            boxShadow: "0 0 54px rgba(212,175,55,.08)",
          }}
        >
          <span style={{ font: "700 21px/1 Georgia,serif", color: "#d4af37" }}>
            QC
          </span>
        </div>
      </div>
      <div
        style={{
          font: "600 10px/1.4 'JetBrains Mono',monospace",
          letterSpacing: ".22em",
          textTransform: "uppercase",
          color: "#7dd3fc",
        }}
      >
        {label}
      </div>
      <div
        style={{
          font: "500 8px/1.4 'JetBrains Mono',monospace",
          letterSpacing: ".16em",
          color: "#536984",
        }}
      >
        HUMAN AUTHORITY · SOURCE PROVENANCE · DEFENSIBLE DECISIONS
      </div>
    </motion.div>
  );
}

/**
 * Queen Califia CyberAI — sovereign prestige entry point.
 * The public UI may evolve independently from production authorization: this
 * shell does not bypass the sovereign edge runtime gate or alter deployment
 * authority.
 */
export default function App() {
  useEffect(() => {
    // Remove credentials left by older dashboard builds. Current credentials
    // live only in React/module memory and expire when the page is reloaded.
    for (const storageName of ["localStorage", "sessionStorage"]) {
      try {
        window[storageName].removeItem("qc_api_key");
        window[storageName].removeItem("qc_admin_key");
      } catch {
        // Storage may be unavailable in private or sandboxed browsing.
      }
    }
  }, []);
  const reduce = !!useReducedMotion();
  const useLegacy = import.meta?.env?.VITE_QC_USE_LEGACY_DASHBOARD === "1";
  const trainingConsole =
    typeof window !== "undefined" &&
    (new URLSearchParams(window.location.search).get("qc_training") === "1" ||
      import.meta?.env?.VITE_QC_TRAINING_CONSOLE === "1");
  const [introComplete, setIntroComplete] = useState(
    () => typeof window !== "undefined" &&
      new URLSearchParams(window.location.search).get("command") === "1",
  );
  // ?intro=1 plays the opening film once; reloading or reduced motion goes straight to the opening.
  const [film, setFilm] = useState(
    () => !reduce && new URLSearchParams(window.location.search).get("intro") === "1",
  );
  useEffect(() => {
    const url = new URL(window.location.href);
    if (!url.searchParams.has("intro")) return;
    url.searchParams.delete("intro");
    try { window.history.replaceState(window.history.state, "", url); } catch { /* The film still plays. */ }
  }, []);
  const playFilm = useCallback(() => setFilm(true), []);
  const endFilm = useCallback(() => setFilm(false), []);
  const primeDashboard = useCallback(() => {
    void loadDashboard();
  }, []);

  if (new URLSearchParams(window.location.search).get("classroom") === "1") {
    return <Suspense fallback={<ShellLoading label="Opening the dispatch desk…" />}><PolicyClassroom /></Suspense>
  }

  if (trainingConsole) {
    return (
      <Suspense
        fallback={<ShellLoading label="Loading training command center..." />}
      >
        <QCTrainingConsole />
      </Suspense>
    );
  }

  if (useLegacy) {
    return (
      <SoundProvider>
        <Suspense
          fallback={<ShellLoading label="Recovering legacy command stack..." />}
        >
          <AppLegacy />
        </Suspense>
      </SoundProvider>
    );
  }

  return (
    <SoundProvider>
      <div data-qc-shell style={{ minHeight: "100vh", overflowX: "clip" }}>
        <AnimatePresence mode="wait">
          {!introComplete ? (
            <motion.div
              key="intro"
              data-qc-shell-motion="intro"
              initial={reduce ? false : { opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={
                reduce
                  ? { opacity: 0 }
                  : { opacity: 0, filter: "blur(10px)", scale: 1.02 }
              }
              transition={{
                duration: reduce ? 0 : 0.6,
                ease: [0.16, 1, 0.3, 1],
              }}
            >
              <SovereignAwakening
                onAwaken={primeDashboard}
                onPlayFilm={playFilm}
                onComplete={() => setIntroComplete(true)}
              />
            </motion.div>
          ) : (
            <motion.div
              key="dashboard"
              data-qc-shell-motion="dashboard"
              initial={
                reduce
                  ? false
                  : { opacity: 0, scale: 1.012, filter: "blur(12px)" }
              }
              animate={{ opacity: 1, scale: 1, filter: "blur(0px)" }}
              transition={{
                duration: reduce ? 0 : 0.8,
                ease: [0.16, 1, 0.3, 1],
              }}
            >
              <SovereignCommandFrame onPlayFilm={playFilm}>
                <Suspense
                  fallback={
                    <ShellLoading label="Materializing command field..." />
                  }
                >
                  <QueenCalifiaUnifiedCommandDashboard />
                </Suspense>
              </SovereignCommandFrame>
            </motion.div>
          )}
        </AnimatePresence>
      </div>
      {film && <SovereignFilm onDone={endFilm} />}
    </SoundProvider>
  );
}
