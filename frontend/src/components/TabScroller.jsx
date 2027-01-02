import React, { useCallback, useEffect, useRef, useState } from "react";

const Arrow = ({ flip }) => (
  <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round"
    strokeLinejoin="round" aria-hidden="true" style={flip ? { transform: "scaleX(-1)" } : undefined}><path d="M9 5l7 7-7 7" /></svg>
);

/** A tab row with a visible scrollbar and arrow buttons, both shown only when the tabs do not fit. */
export default function TabScroller({ children, ...props }) {
  const row = useRef(null);
  const [room, setRoom] = useState({ left: false, right: false });

  const measure = useCallback(() => {
    const el = row.current;
    if (!el) return;
    // Compared with the whole bar, because the arrows take width that the tabs may not need.
    const fits = el.scrollWidth <= el.parentElement.clientWidth;
    const left = !fits && el.scrollLeft > 1;
    const right = !fits && el.scrollLeft + el.clientWidth < el.scrollWidth - 1;
    setRoom((was) => (was.left === left && was.right === right ? was : { left, right }));
  }, []);

  // Tabs change with the view, badges and fonts, so the tabs are watched as well as the row.
  useEffect(() => {
    const observer = new ResizeObserver(measure);
    observer.observe(row.current);
    for (const tab of row.current.children) observer.observe(tab);
    measure();
    return () => observer.disconnect();
  }, [children, measure]);

  // Moved directly: a smooth scroll can start late or be dropped while the dashboard is busy drawing.
  const move = (direction) => {
    row.current.scrollLeft += direction * row.current.clientWidth * 0.7;
    measure();
  };

  const overflowing = room.left || room.right;
  return (
    <div className="qc-tabbar" data-overflowing={overflowing || undefined}>
      {overflowing && <button type="button" tabIndex={-1} aria-label="Scroll sections left" disabled={!room.left} onClick={() => move(-1)}><Arrow flip /></button>}
      <nav {...props} ref={row} className="qc-tabs" role="tablist" onScroll={measure}>{children}</nav>
      {overflowing && <button type="button" tabIndex={-1} aria-label="Scroll sections right" disabled={!room.right} onClick={() => move(1)}><Arrow /></button>}
    </div>
  );
}
