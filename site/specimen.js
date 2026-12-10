"use strict";

// Hero specimen controller. The HTML figure is complete without scripts.
// With WebGL, a realtime scene (specimen-3d.js, three.js subset) loads when
// the figure nears the viewport; GSAP drives its replay on demand.
const base = new URL("./", document.currentScript.src);
const replayLibrary = new URL("./assets/vendor/gsap-3.15.1.min.js", base);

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

for (const specimen of document.querySelectorAll("[data-specimen]")) {
  const replay = specimen.querySelector("[data-specimen-replay]");
  const pause = specimen.querySelector("[data-specimen-pause]");
  const resetView = specimen.querySelector("[data-specimen-reset]");
  const stage = specimen.querySelector("[data-specimen-stage]");
  const hint = specimen.querySelector("[data-specimen-hint]");
  const status = specimen.querySelector("[data-specimen-status]");
  const labelHost = specimen.querySelector("[data-specimen-labels]");
  const labels = new Map([...labelHost.querySelectorAll("[data-step]")].map((item) => [item.dataset.step, item.textContent]));
  const text = labelHost.dataset;
  const replayText = replay.lastElementChild;
  const evidence = Object.fromEntries(["input", "pattern", "detector", "finding"].map((step) =>
    [step, specimen.querySelector(`[data-specimen-${step}]`)]));
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

  // Steps in the realtime view, with the scene state each one settles on.
  const sceneSteps = ["excerpt", "pattern", "decoder", "finding"];
  const settled = {
    "": { shot: 0, band: 0, lift: 0, bits: 0, wave: 0, decode: 0 },
    excerpt: { shot: 1, band: 1, lift: 0, bits: 0, wave: 0, decode: 0 },
    pattern: { shot: 1, band: 1, lift: 1, bits: 0, wave: 0, decode: 0 },
    decoder: { shot: 1, band: 1, lift: 1, bits: 1, wave: 0, decode: 0 },
    finding: { shot: 2, band: 1, lift: 1, bits: 1, wave: 1, decode: 26 },
  };
  // Without the scene, the HTML regions are highlighted in three steps.
  const htmlSteps = ["input", "pattern", "finding"];

  let scene = null;
  let scenePromise = null;
  let library = null;
  let timeline = null;
  let current = "";
  let orbitTween = null;

  const live = () => specimen.dataset.specimenMode === "scene";
  const animated = () => live() && library && !reducedMotion.matches;

  function show(step) {
    current = step;
    specimen.dataset.specimenStep = step;
    const region = { excerpt: "pattern", decoder: "detector" }[step] ?? step;
    for (const [name, element] of Object.entries(evidence)) {
      if (name === region) element.setAttribute("aria-current", "step");
      else element.removeAttribute("aria-current");
    }
    const steps = live() ? sceneSteps : htmlSteps;
    const index = steps.indexOf(step);
    const label = !live() && step === "pattern" ? labels.get("decoder") : labels.get(step);
    if (index >= 0) status.textContent = `${index + 1}/${steps.length} · ${label}`;
    else if (!live()) status.textContent = text.staticHint;
    else status.textContent = reducedMotion.matches ? text.reducedHint : text.readyHint;
  }

  function setLabel() {
    if (!live() || reducedMotion.matches) {
      replayText.textContent = text.nextLabel;
    } else {
      replayText.textContent = current ? text.replayLabel : text.playLabel;
    }
  }

  function applySettled(step) {
    Object.assign(scene.state, settled[step]);
    scene.invalidate();
  }

  function createTimeline() {
    const state = scene.state;
    const tween = (from, to, duration, ease = "power2.inOut") =>
      library.fromTo(state, from, { ...to, duration, ease, immediateRender: false });
    // Render inside GSAP's own animation frame, once per tick. Requesting a
    // separate frame from here would land one frame late and halve the rate.
    return library.timeline({
      paused: true,
      onUpdate: () => scene.renderNow(),
      onComplete: () => {
        pause.hidden = true;
        setLabel();
      },
    })
      .call(() => show("excerpt"), [], 0)
      .add(tween({ band: 0 }, { band: 1 }, 0.45, "power1.out"), 0)
      .add(tween({ shot: 0 }, { shot: 1 }, 2.1), 0.15)
      .call(() => show("pattern"), [], 2.15)
      .add(tween({ lift: 0 }, { lift: 1 }, 1.5, "power2.out"), 2.15)
      .call(() => show("decoder"), [], 5.4)
      .add(tween({ bits: 0 }, { bits: 1 }, 1.1, "power1.inOut"), 5.4)
      .add(tween({ shot: 1 }, { shot: 2 }, 2.2), 8.0)
      .add(tween({ wave: 0 }, { wave: 1 }, 2.6, "none"), 8.2)
      .add(tween({ decode: 0 }, { decode: 26 }, 2.8, "none"), 8.6)
      .call(() => show("finding"), [], 11.4)
      .to({}, { duration: 0.4 }, 11.4);
  }

  function play() {
    if (!animated()) {
      const order = live() ? sceneSteps : htmlSteps;
      const next = order[(order.indexOf(current) + 1) % order.length];
      show(next);
      if (live()) applySettled(next);
      setLabel();
      return;
    }
    // Restarting is safe at any point: every tween sets its own start value.
    orbitTween?.kill();
    Object.assign(scene.state, settled[""], { yaw: 0, tilt: 0 });
    resetView.hidden = true;
    timeline ??= createTimeline();
    timeline.restart();
    pause.hidden = false;
    pause.lastElementChild.textContent = text.pauseLabel;
    replayText.textContent = text.replayLabel;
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

  function bindOrbit() {
    let drag = null;
    stage.addEventListener("pointerdown", (event) => {
      if (event.button !== 0) return;
      drag = { x: event.clientX, y: event.clientY, yaw: scene.state.yaw, tilt: scene.state.tilt, touch: event.pointerType !== "mouse", moved: false };
    });
    stage.addEventListener("pointermove", (event) => {
      if (!drag) return;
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
    const end = () => { drag = null; };
    stage.addEventListener("pointerup", end);
    stage.addEventListener("pointercancel", end);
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
    setLabel();
  }

  async function loadScene() {
    scenePromise ??= (async () => {
      const [{ createSpecimenScene }] = await Promise.all([
        import(new URL("./specimen-3d.js", base).href),
        reducedMotion.matches ? null : loadLibrary().then((value) => { library = value; }).catch(() => {}),
      ]);
      const compact = window.matchMedia("(max-width: 45rem)").matches;
      scene = await createSpecimenScene(stage, { assetBase: new URL("./assets/", base), compact });
      scene.onFrame = () => {
        if (specimen.dataset.specimenMode === "scene") return;
        specimen.dataset.specimenMode = "scene";
        stage.tabIndex = 0;
        stage.setAttribute("role", "group");
        stage.setAttribute("aria-label", text.stageLabel);
        stage.setAttribute("aria-describedby", hint.id);
        hint.hidden = false;
        show(current && sceneSteps.includes(current) ? current : "");
        if (current) applySettled(current);
        setLabel();
      };
      stage.addEventListener("specimen-context-lost", () => {
        timeline?.pause();
        scene.dispose();
        scene = null;
        hint.hidden = true;
        stage.removeAttribute("tabindex");
        stage.removeAttribute("role");
        useHtmlSteps();
      }, { once: true });
      bindOrbit();
      scene.invalidate();
      return scene;
    })().catch(() => {
      useHtmlSteps();
      return null;
    });
    return scenePromise;
  }

  replay.addEventListener("click", async () => {
    if (scenePromise && !scene) await scenePromise;
    play();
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
        loadLibrary().then((value) => { library = value; setLabel(); }).catch(() => {});
      }
      pause.hidden = true;
      applySettled(current);
    }
    setLabel();
    show(current);
  });

  useHtmlSteps();
  status.hidden = false;
  replay.hidden = false;

  if (webglAvailable() && !navigator.connection?.saveData) {
    const observer = new IntersectionObserver((entries) => {
      if (!entries.some((entry) => entry.isIntersecting)) return;
      observer.disconnect();
      loadScene();
    }, { rootMargin: "200px" });
    observer.observe(stage);
  }
}
