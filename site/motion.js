"use strict";

const phaseItems = [...document.querySelectorAll(".stages [data-phase]")];
const phaseByName = new Map(phaseItems.map((item) => [item.dataset.phase, item]));

// One passive scroll reading drives the section marker in the header and the
// active analysis stage. Both are computed from positions, so fast or reverse
// scrolling and anchor jumps land in the same state as slow scrolling.
const navLinks = [...document.querySelectorAll(".site-nav a[href^='#']")];
const navTargets = navLinks.map((link) => document.getElementById(link.hash.slice(1)));
const stages = document.querySelector("[data-stages]");
const scanNow = document.querySelector("[data-scan-now]");
const wide = window.matchMedia("(min-width: 64.0625rem)");
let pending = false;

function readScroll() {
  pending = false;
  const line = window.innerHeight * 0.4;
  let current = -1;
  navTargets.forEach((target, index) => {
    if (target && target.getBoundingClientRect().top <= line) current = index;
  });
  if (current >= 0 && navTargets[current].getBoundingClientRect().bottom < line) current = -1;
  navLinks.forEach((link, index) => link.toggleAttribute("data-current", index === current));

  if (!stages) return;
  if (!wide.matches) {
    stages.removeAttribute("data-live");
    phaseItems.forEach((item) => item.removeAttribute("data-active"));
    if (scanNow) scanNow.textContent = "";
    return;
  }
  stages.setAttribute("data-live", "");
  const bounds = stages.getBoundingClientRect();
  let active = -1;
  phaseItems.forEach((item, index) => {
    if (item.getBoundingClientRect().top <= line) active = index;
  });
  const progress = Math.min(1, Math.max(0, (line - bounds.top) / bounds.height));
  stages.style.setProperty("--progress", progress.toFixed(4));
  phaseItems.forEach((item, index) => item.toggleAttribute("data-active", index === active));
  if (scanNow) {
    scanNow.textContent = active < 0 ? "" :
      `${phaseItems[active].querySelector(".stage-number").textContent} / ${String(phaseItems.length).padStart(2, "0")} · ${phaseItems[active].querySelector(".stage-state").textContent}`;
  }
}

function requestRead() {
  if (pending) return;
  pending = true;
  window.requestAnimationFrame(readScroll);
}

window.addEventListener("scroll", requestRead, { passive: true });
window.addEventListener("resize", requestRead);
window.addEventListener("hashchange", requestRead);
document.addEventListener("toggle", requestRead, true);
wide.addEventListener("change", requestRead);
readScroll();

async function enableReplay(terminal) {
  const lines = [...terminal.querySelectorAll(".terminal-log .line")];
  const controls = terminal.querySelector(".demo-controls");
  const replay = controls.querySelector("[data-replay]");
  const pause = controls.querySelector("[data-pause]");
  const pauseLabel = pause.textContent;
  const motion = window.matchMedia("(prefers-reduced-motion: reduce)");
  let recording;

  try {
    const response = await fetch(terminal.dataset.recording);
    if (!response.ok) return;
    recording = await response.json();
  } catch {
    // The static transcript and native stage disclosures remain available.
    return;
  }
  if (!Array.isArray(recording?.lines) || recording.lines.length !== lines.length ||
      !lines.every((line, index) => line.textContent === recording.lines[index]?.text)) {
    return;
  }

  let shown = lines.length;
  let timer = null;
  let activePhase = null;

  function highlight(phase) {
    const nextPhase = phaseByName.get(phase) ?? null;
    if (nextPhase === activePhase) return;
    activePhase?.removeAttribute("aria-current");
    activePhase = nextPhase;
    activePhase?.setAttribute("aria-current", "step");
  }

  function show(count) {
    shown = count;
    lines.forEach((line, index) => line.classList.toggle("pending", index >= shown));
    highlight(shown === lines.length ? null : recording.lines[shown - 1].phase);
  }

  function finish() {
    window.clearInterval(timer);
    timer = null;
    show(lines.length);
    pause.textContent = pauseLabel;
    pause.setAttribute("aria-disabled", "true");
  }

  function play() {
    pause.textContent = pauseLabel;
    pause.setAttribute("aria-disabled", "false");
    timer = window.setInterval(() => {
      if (shown + 1 === lines.length) finish();
      else show(shown + 1);
    }, 420);
  }

  replay.addEventListener("click", () => {
    if (motion.matches) return;
    window.clearInterval(timer);
    show(1);
    play();
  });

  pause.addEventListener("click", () => {
    if (shown === lines.length || motion.matches) return;
    if (timer === null) play();
    else {
      window.clearInterval(timer);
      timer = null;
      pause.textContent = pause.dataset.resumeLabel;
    }
  });

  function applyMotionPreference() {
    if (motion.matches) {
      if (controls.contains(document.activeElement)) terminal.querySelector(".terminal-log").focus();
      finish();
    }
    controls.hidden = motion.matches;
  }

  motion.addEventListener("change", applyMotionPreference);
  applyMotionPreference();
}

for (const terminal of document.querySelectorAll("[data-recording]")) enableReplay(terminal);
