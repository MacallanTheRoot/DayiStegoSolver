"use strict";

// Runs before first paint. On the first visit in a session, with motion
// allowed, the envelope poster starts hidden so the realtime envelope can
// arrive on an empty desk. specimen.js removes the mark whenever the arrival
// cannot play, and the poster then slides into view.
try {
  if (!sessionStorage.getItem("dayi.letter")
    && !window.matchMedia("(prefers-reduced-motion: reduce)").matches
    && !navigator.connection?.saveData) {
    document.documentElement.setAttribute("data-letter-intro", "");
  }
} catch {
  // Without storage the poster is shown as it is.
}
