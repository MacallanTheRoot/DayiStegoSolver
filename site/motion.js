"use strict";

const phaseItems = [...document.querySelectorAll(".phases [data-phase]")];
const phaseSummaries = phaseItems.map((item) => item.querySelector("summary"));
const phaseByName = new Map(phaseItems.map((item) => [item.dataset.phase, item]));

phaseSummaries.forEach((summary, index) => {
  summary.addEventListener("keydown", (event) => {
    const last = phaseSummaries.length - 1;
    const target = {
      ArrowUp: Math.max(0, index - 1),
      ArrowDown: Math.min(last, index + 1),
      Home: 0,
      End: last,
    }[event.key];
    if (target === undefined) return;
    event.preventDefault();
    phaseSummaries[target].focus();
  });
});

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
