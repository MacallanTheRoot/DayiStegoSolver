"use strict";

// Hero letter controller. The HTML figure is complete without scripts.
// With WebGL, a realtime scene (specimen-3d.js, three.js subset) loads when
// the figure nears the viewport: a sealed envelope arrives on the first visit
// in a session, opens on request, and its sheet is then inspected step by
// step. GSAP drives the motion. The visitor's place is kept for the session,
// so switching language does not start over.
const base = new URL("./", document.currentScript.src);
const replayLibrary = new URL("./assets/vendor/gsap-3.15.1.min.js", base);
const STORE = "dayi.letter";
// letter-intro.js marks a first visit, before the poster is painted.
const root = document.documentElement;
const INTRO_TIMEOUT = 3000;

function webglAvailable() {
  try {
    const probe = document.createElement("canvas");
    return Boolean(probe.getContext("webgl2") || probe.getContext("webgl"));
  } catch {
    return false;
  }
}

function loadLibrary() {
  if (window.gsap) return Promise.resolve(window.gsap);
  return new Promise((resolve, reject) => {
    const script = document.createElement("script");
    script.src = replayLibrary.href;
    script.addEventListener("load", () => resolve(window.gsap));
    script.addEventListener("error", () => {
      script.remove();
      reject(new Error("replay library unavailable"));
    });
    document.head.append(script);
  });
}

function readPlace() {
  try {
    return JSON.parse(sessionStorage.getItem(STORE)) ?? null;
  } catch {
    return null;
  }
}

function savePlace(place) {
  try {
    sessionStorage.setItem(STORE, JSON.stringify(place));
  } catch {
    // Storage can be unavailable; the page still works without it.
  }
}

for (const specimen of document.querySelectorAll("[data-specimen]")) {
  const primary = specimen.querySelector("[data-specimen-replay]");
  const restart = specimen.querySelector("[data-specimen-restart]");
  const pause = specimen.querySelector("[data-specimen-pause]");
  const resetView = specimen.querySelector("[data-specimen-reset]");
  const stage = specimen.querySelector("[data-specimen-stage]");
  const poster = stage.querySelector("img");
  const hint = specimen.querySelector("[data-specimen-hint]");
  const status = specimen.querySelector("[data-specimen-status]");
  const labelHost = specimen.querySelector("[data-specimen-labels]");
  const labels = new Map([...labelHost.querySelectorAll("[data-step]")].map((item) => [item.dataset.step, item.textContent]));
  const text = labelHost.dataset;
  const primaryText = primary.lastElementChild;
  const evidence = Object.fromEntries(["input", "pattern", "detector", "finding"].map((step) =>
    [step, specimen.querySelector(`[data-specimen-${step}]`)]));
  const posters = { closed: poster.getAttribute("src"), open: poster.dataset.openSrc };
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

  // Inspection steps in the realtime view, and the scene state each settles on.
  const sceneSteps = ["excerpt", "pattern", "decoder", "finding"];
  const sealed = { arrive: 1, flap: 0, slide: 0, settle: 0, shot: 0, band: 0, lift: 0, bits: 0, wave: 0, decode: 0 };
  const opened = { ...sealed, flap: 1, slide: 1, settle: 1, shot: 1 };
  const settled = {
    "": opened,
    excerpt: { ...opened, shot: 2, band: 1 },
    pattern: { ...opened, shot: 2, band: 1, lift: 1 },
    decoder: { ...opened, shot: 2, band: 1, lift: 1, bits: 1 },
    finding: { ...opened, shot: 3, band: 1, lift: 1, bits: 1, wave: 1, decode: 26 },
  };
  // Without the scene, the HTML regions are highlighted in three steps.
  const htmlSteps = ["input", "pattern", "finding"];

  const saved = readPlace();
  let phase = saved?.phase === "open" ? "open" : "closed";
  let current = phase === "open" && [...sceneSteps, ...htmlSteps].includes(saved?.step) ? saved.step : "";
  let introPending = root.hasAttribute("data-letter-intro");
  let scene = null;
  let scenePromise = null;
  let library = null;
  let timeline = null;
  let timelines = {};
  let orbitTween = null;

  const live = () => specimen.dataset.specimenMode === "scene";
  const animated = () => live() && library && !reducedMotion.matches;
  const stateFor = () => (phase === "closed" ? sealed : settled[current] ?? opened);

  function remember() {
    savePlace({ phase, step: current });
  }

  // The poster shows the envelope again, with a short slide in when motion is allowed.
  function endIntro() {
    if (!introPending) return;
    introPending = false;
    root.removeAttribute("data-letter-intro");
    remember();
  }

  function show(step) {
    current = step;
    specimen.dataset.specimenPhase = phase;
    specimen.dataset.specimenStep = step;
    const region = { excerpt: "pattern", decoder: "detector" }[step] ?? step;
    for (const [name, element] of Object.entries(evidence)) {
      if (name === region) element.setAttribute("aria-current", "step");
      else element.removeAttribute("aria-current");
    }
    const steps = live() ? sceneSteps : htmlSteps;
    const index = steps.indexOf(step);
    const label = !live() && step === "pattern" ? labels.get("decoder") : labels.get(step);
    if (phase === "closed") status.textContent = text.closedHint;
    else if (index >= 0) status.textContent = `${index + 1}/${steps.length} · ${label}`;
    else if (!live()) status.textContent = text.staticHint;
    else status.textContent = reducedMotion.matches ? text.reducedHint : text.readyHint;
  }

  function setControls() {
    if (phase === "closed") primaryText.textContent = text.openLabel;
    else if (!animated()) primaryText.textContent = current ? text.nextLabel : text.playLabel;
    else primaryText.textContent = current ? text.replayLabel : text.playLabel;
    // Starting over is offered once there is something to replay.
    restart.hidden = phase === "closed" && !animated();
    if (!live()) poster.src = posters[phase];
    stage.dataset.specimenHover = "";
  }

  function hidePause() {
    if (document.activeElement === pause) primary.focus();
    pause.hidden = true;
  }

  function applySettled() {
    Object.assign(scene.state, stateFor());
    scene.invalidate();
  }

  function sequence(build) {
    const state = scene.state;
    const tween = (from, to, duration, ease = "power2.inOut") =>
      library.fromTo(state, from, { ...to, duration, ease, immediateRender: false });
    // Render inside GSAP's own animation frame, once per tick. Requesting a
    // separate frame from here would land one frame late and halve the rate.
    return build(library.timeline({
      paused: true,
      onUpdate: () => scene.renderNow(),
      onComplete: () => {
        hidePause();
        setControls();
      },
    }), tween);
  }

  // Each sequence sets every value it animates, so it can restart at any point.
  const builders = {
    arrival: (line, tween) => line.add(tween({ arrive: 0 }, { arrive: 1 }, 1.05, "none"), 0),
    open: (line, tween) => line
      .add(tween({ flap: 0 }, { flap: 1 }, 0.8, "none"), 0)
      .add(tween({ slide: 0 }, { slide: 1 }, 1.45), 0.55)
      .add(tween({ shot: 0 }, { shot: 1 }, 1.85, "power1.inOut"), 0.45)
      .add(tween({ settle: 0 }, { settle: 1 }, 0.4, "power1.out"), 1.95)
      .call(() => show(""), [], 2.35),
    inspect: (line, tween) => line
      .call(() => show("excerpt"), [], 0)
      .add(tween({ band: 0 }, { band: 1 }, 0.45, "power1.out"), 0)
      .add(tween({ shot: 1 }, { shot: 2 }, 2.1), 0.15)
      .call(() => show("pattern"), [], 2.15)
      .add(tween({ lift: 0 }, { lift: 1 }, 1.5, "power2.out"), 2.15)
      .call(() => show("decoder"), [], 5.4)
      .add(tween({ bits: 0 }, { bits: 1 }, 1.1, "power1.inOut"), 5.4)
      .add(tween({ shot: 2 }, { shot: 3 }, 2.2), 8.0)
      .add(tween({ wave: 0 }, { wave: 1 }, 2.6, "none"), 8.2)
      .add(tween({ decode: 0 }, { decode: 26 }, 2.8, "none"), 8.6)
      .call(() => show("finding"), [], 11.4)
      .to({}, { duration: 0.4 }, 11.4),
  };

  function run(name, from) {
    timeline?.pause();
    orbitTween?.kill();
    Object.assign(scene.state, from, { yaw: 0, tilt: 0 });
    resetView.hidden = true;
    timelines[name] ??= sequence(builders[name]);
    timeline = timelines[name];
    timeline.restart();
    if (name === "arrival") {
      hidePause();
    } else {
      pause.hidden = false;
      pause.lastElementChild.textContent = text.pauseLabel;
    }
    setControls();
  }

  function openLetter() {
    endIntro();
    phase = "open";
    current = "";
    remember();
    show("");
    if (animated()) run("open", sealed);
    else if (live()) applySettled();
    setControls();
  }

  function inspect() {
    if (!animated()) {
      const order = live() ? sceneSteps : htmlSteps;
      const next = order[(order.indexOf(current) + 1) % order.length];
      show(next);
      remember();
      if (live()) applySettled();
      setControls();
      return;
    }
    run("inspect", opened);
    remember();
  }

  function startOver() {
    endIntro();
    phase = "closed";
    current = "";
    remember();
    show("");
    if (animated()) {
      run("arrival", { ...sealed, arrive: 0 });
    } else {
      timeline?.pause();
      hidePause();
      if (live()) applySettled();
    }
    setControls();
  }

  function togglePause() {
    if (!timeline) return;
    timeline.paused(!timeline.paused());
    pause.lastElementChild.textContent = timeline.paused() ? text.resumeLabel : text.pauseLabel;
  }

  // Bounded orbit: a small yaw and tilt on top of the current shot.
  const LIMIT = { yaw: 0.38, tilt: 0.22 };
  function orbit(yaw, tilt) {
    const state = scene.state;
    orbitTween?.kill();
    state.yaw = Math.max(-LIMIT.yaw, Math.min(LIMIT.yaw, yaw));
    state.tilt = Math.max(-LIMIT.tilt, Math.min(LIMIT.tilt, tilt));
    resetView.hidden = false;
    scene.invalidate();
  }

  function resetOrbit() {
    const state = scene.state;
    if (library && !reducedMotion.matches) {
      orbitTween = library.to(state, { yaw: 0, tilt: 0, duration: 0.6, ease: "power2.out", onUpdate: () => scene.renderNow() });
    } else {
      state.yaw = 0;
      state.tilt = 0;
      scene.invalidate();
    }
  }

  function bindStage() {
    let drag = null;
    stage.addEventListener("pointerdown", (event) => {
      if (event.button !== 0) return;
      drag = { x: event.clientX, y: event.clientY, yaw: scene.state.yaw, tilt: scene.state.tilt, touch: event.pointerType !== "mouse", moved: false };
    });
    stage.addEventListener("pointermove", (event) => {
      if (!drag) {
        if (event.pointerType === "mouse") {
          stage.dataset.specimenHover = phase === "closed" && scene?.hitsEnvelope(event.clientX, event.clientY) ? "envelope" : "";
        }
        return;
      }
      const dx = event.clientX - drag.x;
      const dy = event.clientY - drag.y;
      // On touch, vertical movement stays with page scrolling.
      if (drag.touch && !drag.moved && Math.abs(dy) > Math.abs(dx)) {
        drag = null;
        return;
      }
      if (!drag.moved && Math.hypot(dx, dy) > 4) {
        drag.moved = true;
        stage.setPointerCapture(event.pointerId);
      }
      if (!drag.moved) return;
      const width = stage.clientWidth || 1;
      orbit(drag.yaw - (dx / width) * 1.1, drag.touch ? drag.tilt : drag.tilt + (dy / width) * 0.8);
    });
    stage.addEventListener("pointerup", (event) => {
      // A tap or click on the sealed envelope opens it.
      if (drag && !drag.moved && phase === "closed" && scene?.hitsEnvelope(event.clientX, event.clientY)) openLetter();
      drag = null;
    });
    stage.addEventListener("pointercancel", () => { drag = null; });
    stage.addEventListener("keydown", (event) => {
      const step = 0.06;
      const { yaw, tilt } = scene.state;
      const moves = {
        ArrowLeft: [yaw + step, tilt], ArrowRight: [yaw - step, tilt],
        ArrowUp: [yaw, tilt + step], ArrowDown: [yaw, tilt - step],
      };
      if (moves[event.key]) {
        orbit(...moves[event.key]);
      } else if (event.key === "Home" || event.key === "Escape") {
        resetOrbit();
      } else {
        return;
      }
      event.preventDefault();
    });
  }

  function useHtmlSteps() {
    specimen.dataset.specimenMode = "manual";
    show(current && htmlSteps.includes(current) ? current : "");
    setControls();
  }

  // The arrival waits until the stage is mostly in view.
  function arriveWhenVisible() {
    const observer = new IntersectionObserver((entries) => {
      if (!entries.some((entry) => entry.intersectionRatio >= 0.35)) return;
      observer.disconnect();
      if (!introPending || phase !== "closed") return;
      introPending = false;
      remember();
      run("arrival", { ...sealed, arrive: 0 });
    }, { threshold: [0, 0.35] });
    observer.observe(stage);
  }

  async function loadScene() {
    scenePromise ??= (async () => {
      const [{ createSpecimenScene }] = await Promise.all([
        import(new URL("./specimen-3d.js", base).href),
        reducedMotion.matches ? null : loadLibrary().then((value) => { library = value; }).catch(() => {}),
      ]);
      const compact = window.matchMedia("(max-width: 45rem)").matches;
      scene = await createSpecimenScene(stage, { assetBase: new URL("./assets/", base), compact });
      const arriving = introPending && Boolean(library) && !reducedMotion.matches;
      if (!arriving) endIntro();
      Object.assign(scene.state, arriving ? { ...sealed, arrive: 0 } : stateFor());
      scene.onFrame = () => {
        if (live()) return;
        specimen.dataset.specimenMode = "scene";
        // The live canvas now covers the stage; the poster is no longer needed.
        root.removeAttribute("data-letter-intro");
        stage.tabIndex = 0;
        stage.setAttribute("role", "group");
        stage.setAttribute("aria-label", text.stageLabel);
        stage.setAttribute("aria-describedby", hint.id);
        hint.hidden = false;
        if (!sceneSteps.includes(current)) current = "";
        show(current);
        setControls();
        if (arriving) arriveWhenVisible();
      };
      stage.addEventListener("specimen-context-lost", () => {
        timeline?.pause();
        hidePause();
        scene.dispose();
        scene = null;
        hint.hidden = true;
        stage.removeAttribute("tabindex");
        stage.removeAttribute("role");
        stage.removeAttribute("aria-label");
        stage.removeAttribute("aria-describedby");
        endIntro();
        useHtmlSteps();
      }, { once: true });
      bindStage();
      scene.invalidate();
      return scene;
    })().catch(() => {
      endIntro();
      useHtmlSteps();
      return null;
    });
    return scenePromise;
  }

  primary.addEventListener("click", async () => {
    if (scenePromise && !scene) await scenePromise;
    if (phase === "closed") openLetter();
    else inspect();
  });
  restart.addEventListener("click", async () => {
    if (scenePromise && !scene) await scenePromise;
    startOver();
  });
  pause.addEventListener("click", togglePause);
  resetView.addEventListener("click", () => {
    resetOrbit();
    resetView.hidden = true;
  });
  reducedMotion.addEventListener("change", () => {
    timeline?.pause();
    if (live()) {
      if (!reducedMotion.matches && !library) {
        loadLibrary().then((value) => { library = value; setControls(); }).catch(() => {});
      }
      hidePause();
      applySettled();
    }
    show(current);
    setControls();
  });

  useHtmlSteps();
  status.hidden = false;
  primary.hidden = false;

  if (webglAvailable() && !navigator.connection?.saveData) {
    // If the scene is slow to arrive, show the poster instead of an empty desk.
    const timer = setTimeout(() => { if (!scene) endIntro(); }, INTRO_TIMEOUT);
    const observer = new IntersectionObserver((entries) => {
      if (!entries.some((entry) => entry.isIntersecting)) return;
      observer.disconnect();
      loadScene().then(() => clearTimeout(timer));
    }, { rootMargin: "200px" });
    observer.observe(stage);
  } else {
    endIntro();
  }
}
