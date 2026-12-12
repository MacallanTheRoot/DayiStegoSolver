"use strict";

// Hero letter controller. The HTML figure is complete without scripts.
// "Dayı'nın Gece Nöbeti": the figure opens at the Denetim Kulübesi booth in
// the rain (authoring/kulube_build.py), Dayı behind the counter and "DOSYA
// 001" within reach. The still of that view is the first paint and the
// view without WebGL. "Zarfı aç", or the envelope itself, runs one movement:
// the envelope slides to the visitor, the red clasp comes loose, the flap
// opens and the sheet comes out to the middle of the view, where the
// inspection continues on the same sheet, right of Dayı's pencil line.
// With WebGL, a realtime scene (specimen-3d.js, three.js subset) replaces
// the poster with the same envelope at rest, front up. Nothing moves until
// the visitor acts: turn the envelope, open it, draw the sheet out by its
// edge, then inspect the line or go to the report. GSAP drives each
// movement. The visitor's place is kept for the session, so switching
// language does not start over.
const base = new URL("./", document.currentScript.src);
const motionLibrary = new URL("./assets/vendor/gsap-3.15.1.min.js", base);
const STORE = "dayi.letter";

function webglAvailable() {
  try {
    const probe = document.createElement("canvas");
    return Boolean(probe.getContext("webgl2") || probe.getContext("webgl"));
  } catch {
    return false;
  }
}

// A renderer that draws in software (Chrome's SwiftShader, Mesa's llvmpipe
// or softpipe, Windows' basic display driver) is known to be slow before the
// first frame is drawn. Chrome names it only through the debug extension;
// Firefox names it directly.
function softwareRenderer() {
  try {
    const gl = document.createElement("canvas").getContext("webgl");
    if (!gl) return false;
    let name = gl.getParameter(gl.RENDERER);
    if (name === "WebKit WebGL") {
      const info = gl.getExtension("WEBGL_debug_renderer_info");
      if (info) name = gl.getParameter(info.UNMASKED_RENDERER_WEBGL);
    }
    gl.getExtension("WEBGL_lose_context")?.loseContext();
    return /SwiftShader|llvmpipe|softpipe|Basic Render/i.test(name);
  } catch {
    return false;
  }
}

function loadLibrary() {
  if (window.gsap) return Promise.resolve(window.gsap);
  return new Promise((resolve, reject) => {
    const script = document.createElement("script");
    script.src = motionLibrary.href;
    script.addEventListener("load", () => resolve(window.gsap));
    script.addEventListener("error", () => {
      script.remove();
      reject(new Error("motion library unavailable"));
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
  const first = specimen.querySelector('[data-specimen-choice="first"]');
  const second = specimen.querySelector('[data-specimen-choice="second"]');
  const report = specimen.querySelector("[data-specimen-report]");
  const restart = specimen.querySelector("[data-specimen-restart]");
  const pause = specimen.querySelector("[data-specimen-pause]");
  const resetView = specimen.querySelector("[data-specimen-reset]");
  const more = specimen.querySelector("[data-specimen-more]");
  const stage = specimen.querySelector("[data-specimen-stage]");
  const poster = stage.querySelector("img[data-open-src]");
  const plate = stage.querySelector("[data-specimen-plate]");
  const note = stage.querySelector("[data-specimen-note]");
  const controls = specimen.querySelector(".specimen-controls");
  const hint = specimen.querySelector("[data-specimen-hint]");
  const status = specimen.querySelector("[data-specimen-status]");
  const labelHost = specimen.querySelector("[data-specimen-labels]");
  const labels = new Map([...labelHost.querySelectorAll("[data-step]")].map((item) => [item.dataset.step, item.textContent]));
  const text = labelHost.dataset;
  const evidence = Object.fromEntries(["input", "pattern", "detector", "finding"].map((step) =>
    [step, specimen.querySelector(`[data-specimen-${step}]`)]));
  const posters = { sealed: poster.getAttribute("src"), out: poster.dataset.openSrc };
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

  // Inspection steps in the realtime view, and the scene state each settles on.
  const sceneSteps = ["excerpt", "pattern", "decoder", "finding"];
  const inspection = { band: 0, lift: 0, bits: 0, wave: 0, decode: 0 };
  const out = { turn: 0, flap: 1, slide: 1, grip: 0, settle: 1, shot: 1, approach: 1, seal: 1, reach: 1, view: 1, ...inspection };
  // The booth's opening view: the envelope waits on the counter, sealed.
  const desk = { ...out, turn: 0, flap: 0, slide: 0, settle: 0, shot: 0, approach: 0, seal: 0, reach: 0, view: 0 };
  const settled = {
    "": out,
    excerpt: { ...out, shot: 2, band: 1 },
    pattern: { ...out, shot: 2, band: 1, lift: 1 },
    decoder: { ...out, shot: 2, band: 1, lift: 1, bits: 1 },
    finding: { ...out, shot: 3, band: 1, lift: 1, bits: 1, wave: 1, decode: 26 },
  };
  // Without the scene, the HTML regions are highlighted in three steps.
  const htmlSteps = ["input", "pattern", "finding"];
  let edge = 0.13;

  // phase: sealed, open (the sheet's edge or more of it out) or out.
  // face: which side of the sealed envelope is up.
  const saved = readPlace();
  // At the booth: the envelope waits on the counter, flap side up.
  let atDesk = Boolean(plate) && (!saved || saved.desk === true);
  let phase = atDesk ? "sealed" : ["sealed", "open", "out"].includes(saved?.phase) ? saved.phase : "sealed";
  let face = atDesk || (phase === "sealed" && saved?.face === "back") ? "back" : phase === "sealed" ? "front" : "back";
  let slide = phase === "open" ? Math.min(0.96, Math.max(edge, Number(saved?.slide) || edge)) : 0;
  let current = !atDesk && phase === "out" && [...sceneSteps, ...htmlSteps].includes(saved?.step) ? saved.step : "";
  // The realtime choices are offered as soon as a scene can be expected.
  let realtime = webglAvailable() && !navigator.connection?.saveData;
  let scene = null;
  let scenePromise = null;
  let library = null;
  let timeline = null;
  let orbitTween = null;
  let busy = false;
  let pulling = null;
  // Whether the visitor has gone on down the page since the envelope was
  // opened: the reminder that there is more below has then done its work.
  let movedOn = false;
  // Whether this device draws too slowly for the animation (see watchPace).
  let slow = realtime && softwareRenderer();
  specimen.toggleAttribute("data-specimen-slow", slow);

  const live = () => specimen.dataset.specimenMode === "scene";
  const animated = () => live() && library && !reducedMotion.matches && !slow;

  function stateFor() {
    if (atDesk) return desk;
    if (phase === "sealed") return { ...out, turn: face === "front" ? 1 : 0, flap: 0, slide: 0, settle: 0, shot: 0 };
    if (phase === "open") return { ...out, flap: 1, slide, settle: 0, shot: 0 };
    return settled[current] ?? out;
  }

  function remember() {
    savePlace({ phase, face, slide, step: current, desk: atDesk });
  }

  function placeControls() {
    if (!atDesk || !live() || !scene?.anchor) {
      controls.style.removeProperty("--controls-x");
      controls.style.removeProperty("--controls-y");
      return;
    }
    const [x, y] = scene.anchor();
    const box = stage.getBoundingClientRect();
    const frame = specimen.getBoundingClientRect();
    controls.style.setProperty("--controls-x", `${(box.left - frame.left + x).toFixed(1)}px`);
    controls.style.setProperty("--controls-y", `${(box.top - frame.top + y + 14).toFixed(1)}px`);
  }

  function setDesk(value) {
    atDesk = value;
    specimen.toggleAttribute("data-specimen-desk", value);
  }

  // The margin note: over the still at the desk, then on the live sheet
  // while the selected line is the step; it is the page's annotation, not
  // part of the file.
  function placeNote() {
    if (!note) return;
    const shown = !atDesk && live() && phase === "out" && current === "excerpt" && scene;
    note.hidden = !shown;
    if (!shown) return;
    const [x, y] = scene.pencil();
    // Kept inside the view on a narrow screen.
    const room = stage.clientWidth - note.offsetWidth - 22;
    note.style.setProperty("--note-left", `${Math.min(x, room).toFixed(1)}px`);
    note.style.setProperty("--note-top", `${y.toFixed(1)}px`);
  }

  function show(step) {
    current = step;
    specimen.dataset.specimenPhase = phase;
    specimen.dataset.specimenFace = face;
    specimen.dataset.specimenStep = step;
    const region = { excerpt: "pattern", decoder: "detector" }[step] ?? step;
    for (const [name, element] of Object.entries(evidence)) {
      if (name === region) element.setAttribute("aria-current", "step");
      else element.removeAttribute("aria-current");
    }
    const steps = live() ? sceneSteps : htmlSteps;
    const index = steps.indexOf(step);
    const label = !live() && step === "pattern" ? labels.get("decoder") : labels.get(step);
    if (atDesk) status.textContent = text.deskHint;
    else if (phase === "sealed") status.textContent = !realtime ? text.closedHint : face === "front" ? text.frontHint : text.backHint;
    else if (phase === "open") status.textContent = slide > edge + 0.02 ? text.partialHint : text.openHint;
    else if (index >= 0) status.textContent = `${index + 1}/${steps.length} · ${label}`;
    else if (!live()) status.textContent = text.staticHint;
    else status.textContent = reducedMotion.matches || slow ? text.reducedHint : text.readyHint;
    offerMore();
  }

  // Once the animation has run to its end (the flag reported), a reminder
  // fades in over the bar: the page goes on below the scene. Without motion
  // it is there as soon as the sheet is out.
  function offerMore() {
    more.hidden = movedOn || atDesk || phase !== "out" || (animated() && current !== "finding");
  }

  // Two choices at a time, next to the object.
  function setControls() {
    // Whether the keyboard was here before any choice is hidden: hiding the
    // focused button drops focus to the page.
    const focused = document.activeElement;
    const holding = focused !== document.body && specimen.contains(focused);
    if (atDesk) {
      first.hidden = true;
      second.hidden = false;
      second.textContent = text.openLabel;
    } else if (phase === "sealed") {
      first.hidden = !realtime;
      second.hidden = false;
      first.textContent = face === "front" ? text.turnLabel : text.frontLabel;
      second.textContent = text.openLabel;
    } else if (phase === "open") {
      first.hidden = false;
      second.hidden = false;
      first.textContent = text.pullLabel;
      second.textContent = text.closeLabel;
    } else {
      first.hidden = false;
      second.hidden = true;
      first.textContent = !current ? text.playLabel : !animated() ? text.nextLabel : text.replayLabel;
    }
    report.hidden = phase !== "out";
    restart.hidden = atDesk || (phase === "sealed" && (face === "front" || !realtime));
    for (const control of [first, second, restart]) control.setAttribute("aria-disabled", String(busy));
    // A control that has just gone away hands focus to the next choice.
    if (holding && (focused.hidden || document.activeElement === document.body)) {
      (first.hidden ? second : first).focus({ preventScroll: true });
    }
    if (!live()) poster.src = phase === "sealed" ? posters.sealed : posters.out;
    stage.dataset.specimenHover = "";
    placeGrip();
    placeNote();
    placeControls();
  }

  function hidePause() {
    if (document.activeElement === pause) first.focus();
    pause.hidden = true;
  }

  // One action, one movement; the controls wait until it has settled.
  function move(build, { inspecting = false, then = null } = {}) {
    timeline?.kill();
    orbitTween?.kill();
    Object.assign(scene.state, { yaw: 0, tilt: 0 });
    resetView.hidden = true;
    const state = scene.state;
    busy = !inspecting;
    const line = library.timeline({
      onUpdate: () => scene.renderNow(),
      onComplete: () => {
        busy = false;
        hidePause();
        show(current);
        setControls();
        remember();
        updateAmbient();
        then?.();
      },
    });
    build(line, (vars, duration, ease, at) => line.to(state, { ...vars, duration, ease }, at));
    timeline = line;
    if (inspecting) {
      pause.hidden = false;
      pause.lastElementChild.textContent = text.pauseLabel;
    } else {
      hidePause();
    }
    show(current);
    setControls();
    remember();
  }

  // Without motion, each action lands on its result at once.
  function jump() {
    timeline?.kill();
    delivering(false);
    busy = false;
    hidePause();
    if (live()) {
      Object.assign(scene.state, stateFor());
      scene.invalidate();
    }
    show(current);
    setControls();
    remember();
  }

  function turn() {
    if (busy || atDesk || phase !== "sealed" || !realtime) return;
    face = face === "front" ? "back" : "front";
    if (!animated()) return jump();
    move((line, to) => to({ turn: face === "front" ? 1 : 0 }, 1.0, "power2.inOut", 0));
  }

  function openEnvelope() {
    if (atDesk) return deliver();
    if (busy || phase !== "sealed") return;
    const turning = face === "front";
    face = "back";
    phase = realtime ? "open" : "out";
    slide = edge;
    current = "";
    if (!animated()) return jump();
    move((line, to) => {
      if (turning) to({ turn: 0 }, 1.0, "power2.inOut", 0);
      const at = turning ? 1.05 : 0;
      to({ flap: 1 }, 0.8, "none", at);
      to({ slide: edge }, 0.55, "power2.out", at + 0.6);
    });
  }

  // A partly drawn sheet goes back in before the flap folds over.
  function closeEnvelope() {
    if (busy || phase !== "open") return;
    const from = live() ? scene.state.slide : slide;
    phase = "sealed";
    face = "back";
    slide = 0;
    if (!animated()) return jump();
    move((line, to) => {
      const back = 0.3 + 0.9 * from;
      to({ slide: 0, grip: 0 }, back, "power2.inOut", 0);
      to({ flap: 0 }, 0.75, "none", back);
    });
  }

  // Completing the extraction: the sheet comes the rest of the way out,
  // lies down, and the view moves to its printed header.
  function pullOut() {
    if (busy || phase !== "open") return;
    const from = live() ? scene.state.slide : slide;
    phase = "out";
    slide = 0;
    current = "";
    if (!animated()) return jump();
    move((line, to) => {
      const rest = 0.3 + 1.0 * (1 - from);
      to({ slide: 1, grip: 0 }, rest, "power2.inOut", 0);
      to({ settle: 1 }, 0.4, "power1.out", rest - 0.1);
      to({ shot: 1 }, 1.5, "power1.inOut", Math.max(0, rest - 0.35));
    });
  }

  // Each step is saved as it is reached, so a language switch mid-way
  // restores it.
  function reach(step) {
    show(step);
    remember();
  }

  function inspect() {
    if (busy || phase !== "out") return;
    if (!animated()) {
      const order = live() ? sceneSteps : htmlSteps;
      current = order[(order.indexOf(current) + 1) % order.length];
      return jump();
    }
    Object.assign(scene.state, out);
    current = "excerpt";
    move((line, to) => {
      to({ band: 1 }, 0.45, "power1.out", 0);
      to({ shot: 2 }, 2.1, "power2.inOut", 0.15);
      line.call(reach, ["pattern"], 2.15);
      to({ lift: 1 }, 1.5, "power2.out", 2.15);
      line.call(reach, ["decoder"], 5.4);
      to({ bits: 1 }, 1.1, "power1.inOut", 5.4);
      to({ shot: 3 }, 2.2, "power2.inOut", 8.0);
      to({ wave: 1 }, 2.6, "none", 8.2);
      to({ decode: 26 }, 2.8, "none", 8.6);
      line.call(reach, ["finding"], 11.4);
      line.to({}, { duration: 0.4 }, 11.4);
    }, { inspecting: true });
  }

  // Back to the sealed envelope, front up: each step of the way in reverse.
  function startOver() {
    if (busy) return;
    const was = phase;
    phase = "sealed";
    face = "front";
    slide = 0;
    current = "";
    if (!animated()) return jump();
    const state = scene.state;
    move((line, to) => {
      let at = 0;
      if (was === "out") {
        to({ ...inspection, shot: 0, settle: 0 }, 1.0, "power2.inOut", 0);
        at = 0.8;
      }
      if (state.slide > 0) {
        const back = 0.3 + 0.9 * (was === "out" ? 1 : state.slide);
        to({ slide: 0, grip: 0 }, back, "power2.inOut", at);
        at += back;
      }
      if (state.flap > 0) {
        to({ flap: 0 }, 0.75, "none", at);
        at += 0.8;
      }
      if (state.turn < 1) to({ turn: 1 }, 1.0, "power2.inOut", at);
    });
  }

  function togglePause() {
    if (!timeline) return;
    timeline.paused(!timeline.paused());
    pause.lastElementChild.textContent = timeline.paused() ? text.resumeLabel : text.pauseLabel;
  }

  // The sheet's edge is held through an element laid over it, so touch
  // anywhere else on the stage still scrolls the page.
  const grip = document.createElement("div");
  grip.className = "specimen-grip";
  grip.setAttribute("aria-hidden", "true");
  grip.hidden = true;

  function placeGrip() {
    const shown = live() && phase === "open" && !busy;
    grip.hidden = !shown;
    if (!shown) return;
    const area = scene.grip();
    const top = Math.max(0, area.top - 20);
    grip.style.left = `${area.left - 8}px`;
    grip.style.top = `${top}px`;
    grip.style.width = `${area.right - area.left + 16}px`;
    grip.style.height = `${Math.max(48, area.bottom - top + 8)}px`;
  }

  function hold(value) {
    if (library && !reducedMotion.matches) {
      library.to(scene.state, { grip: value, duration: 0.2, ease: "power2.out", overwrite: "auto", onUpdate: () => scene.renderNow() });
    } else {
      scene.state.grip = value;
      scene.invalidate();
    }
  }

  function bindGrip() {
    stage.append(grip);
    grip.addEventListener("pointerdown", (event) => {
      if (busy || pulling || phase !== "open" || event.button !== 0) return;
      event.preventDefault();
      event.stopPropagation();
      grip.setPointerCapture(event.pointerId);
      pulling = { id: event.pointerId, held: scene.holdAt(event.clientX, event.clientY) };
      grip.dataset.held = "";
      hold(1);
    });
    grip.addEventListener("pointermove", (event) => {
      if (pulling?.id !== event.pointerId) return;
      // The point taken hold of stays under the pointer or finger.
      scene.state.slide = scene.slideUnder(event.clientY, pulling.held);
      scene.invalidate();
    });
    const release = (event) => {
      if (pulling?.id !== event.pointerId) return;
      pulling = null;
      delete grip.dataset.held;
      slide = scene.state.slide;
      hold(0);
      if (slide >= 0.96) {
        pullOut();
        return;
      }
      show("");
      setControls();
      remember();
    };
    grip.addEventListener("pointerup", release);
    grip.addEventListener("pointercancel", release);
    grip.addEventListener("lostpointercapture", release);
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

  // What a click or tap on a part of the scene does in each phase.
  function actionFor(part) {
    if (phase === "sealed" && part === "front") return turn;
    if (phase === "sealed" && (part === "body" || part === "flap")) return openEnvelope;
    if (phase === "open" && part === "flap") return closeEnvelope;
    return null;
  }

  function bindStage() {
    let drag = null;
    stage.addEventListener("pointerdown", (event) => {
      if (event.button !== 0 || !scene) return;
      drag = { x: event.clientX, y: event.clientY, yaw: scene.state.yaw, tilt: scene.state.tilt, touch: event.pointerType !== "mouse", moved: false };
    });
    stage.addEventListener("pointermove", (event) => {
      if (!scene) {
        drag = null;
        return;
      }
      if (!drag) {
        if (event.pointerType === "mouse" && scene) {
          stage.dataset.specimenHover = !busy && actionFor(scene.pick(event.clientX, event.clientY)) ? "part" : "";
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
      if (drag && !drag.moved && !busy && scene) actionFor(scene.pick(event.clientX, event.clientY))?.();
      drag = null;
    });
    stage.addEventListener("pointercancel", () => { drag = null; });
    stage.addEventListener("keydown", (event) => {
      if (!scene) return;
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

  // Without the scene there is the sealed poster and the sheet out, nothing
  // between, and the three HTML highlights.
  function useHtmlSteps() {
    realtime = false;
    specimen.dataset.specimenMode = "manual";
    if (phase === "open") phase = "out";
    if (!htmlSteps.includes(current)) current = "";
    show(current);
    setControls();
  }

  // Without the scene from here on: the static view, as without WebGL.
  function dropScene() {
    realtime = false;
    if (scene) {
      timeline?.kill();
      orbitTween?.kill();
      library?.killTweensOf(scene.state);
      resetView.hidden = true;
      busy = false;
      pulling = null;
      hidePause();
      scene.dispose();
      scene = null;
      grip.remove();
      hint.hidden = true;
      stage.removeAttribute("tabindex");
      stage.removeAttribute("role");
      stage.removeAttribute("aria-label");
      stage.removeAttribute("aria-describedby");
    }
    useHtmlSteps();
  }

  // Frames drawn since the scene first showed.
  let framesLive = 0;

  async function loadScene() {
    scenePromise ??= (async () => {
      const [{ createSpecimenScene }] = await Promise.all([
        import(new URL("./specimen-3d.js", base).href),
        reducedMotion.matches ? null : loadLibrary().then((value) => { library = value; }).catch(() => {}),
      ]);
      // The visitor went on to the file without it (see deliver).
      if (!realtime) return null;
      const compact = window.matchMedia("(max-width: 45rem)").matches;
      scene = await createSpecimenScene(stage, { assetBase: new URL("./assets/", base), compact, booth: Boolean(plate) });
      if (!realtime) {
        scene.dispose();
        scene = null;
        return null;
      }
      edge = scene.edge;
      if (phase === "out" && !sceneSteps.includes(current)) current = "";
      Object.assign(scene.state, stateFor());
      scene.onFrame = () => {
        if (live()) framesLive += 1;
        if (!live()) {
          specimen.dataset.specimenMode = "scene";
          stage.tabIndex = 0;
          stage.setAttribute("role", "group");
          stage.setAttribute("aria-label", text.stageLabel);
          stage.setAttribute("aria-describedby", hint.id);
          hint.hidden = false;
          show(current);
          setControls();
          updateAmbient();
        }
        if (pulling || !busy) placeGrip();
        placeNote();
        placeControls();
        watchPace();
        const drawn = afterFrame;
        afterFrame = null;
        drawn?.();
      };
      stage.addEventListener("specimen-context-lost", dropScene, { once: true });
      bindStage();
      bindGrip();
      scene.invalidate();
      return scene;
    })().catch(() => {
      useHtmlSteps();
      return null;
    });
    return scenePromise;
  }

  const sceneSettled = async () => {
    if (scenePromise && !scene) await scenePromise;
  };
  // The full sheet holds still for reading for about 1.5 s before the
  // inspection moves in on the line. The view comes to rest before its
  // tween ends (its last stretch barely moves), a little sooner on a narrow
  // screen, so the timeline adds less than that after 7.1 s; measured on
  // normal-speed recordings.
  const readPause = () => (window.matchMedia("(max-width: 45rem)").matches ? 0.05 : 0.6);
  // Where a frame takes more than half a second, GSAP's lag smoothing moves
  // a timeline on only 33 ms a frame: on software WebGL at 1440 px (about
  // 0.8 s a frame) the 7.1 s delivery took about three minutes. Two such
  // frames in a row while the scene draws without a break (the booth's
  // weather or the delivery; the first frame of each run is not counted, a
  // GPU's slowest single frames measured 50-150 ms) mark the device as slow,
  // whether before "Zarfı aç" or once the envelope has begun to open; a
  // software renderer is marked from the start. The delivery then shows its
  // three moments, each faded in, and the file is stepped through as without
  // motion.
  const SLOW_FRAME = 500;
  let lastFrame = 0;
  let slowFrames = 0;
  let afterFrame = null;
  let carrying = null;
  function watchPace() {
    const now = performance.now();
    const drawing = Boolean(timeline?.isActive()) || ambientWanted();
    const interval = lastFrame && drawing ? now - lastFrame : 0;
    lastFrame = drawing ? now : 0;
    slowFrames = interval > SLOW_FRAME ? slowFrames + 1 : 0;
    if (slow || slowFrames < 2) return;
    slow = true;
    specimen.toggleAttribute("data-specimen-slow", true);
    if (!carrying?.isActive()) return;
    const at = carrying.time();
    // Outside GSAP's own update, from the moment the delivery had reached.
    setTimeout(() => deliverInBeats(at < 2.7 ? 0 : at < 4.7 ? 1 : 2));
  }

  // The delivery's three moments: the envelope open where it lies, the open
  // envelope carried to the visitor with the sheet inside, the sheet filling
  // the view (the state the animation ends on).
  const beats = [
    { ...desk, seal: 1, flap: 1, slide: 0.2 },
    { ...desk, seal: 1, flap: 1, slide: 0.2, approach: 1, reach: 1 },
    out,
  ];
  const beatHold = [900, 1100];
  async function deliverInBeats(from) {
    carrying = null;
    timeline?.kill();
    timeline = null;
    busy = true;
    hidePause();
    delivering(true);
    const canvas = stage.querySelector("canvas");
    for (let index = from; index < beats.length; index += 1) {
      if (!scene || atDesk) return;
      // A short dip while the next moment is drawn, then it fades in.
      canvas.animate([{ opacity: 1 }, { opacity: 0.4 }], { duration: 200, fill: "forwards" });
      Object.assign(scene.state, beats[index]);
      await new Promise((resolve) => {
        afterFrame = resolve;
        scene.invalidate();
      });
      // Held by the clock, not by frames: a frame here takes up to a second.
      const shown = canvas.animate([{ opacity: 0.4 }, { opacity: 1 }], { duration: 300, easing: "ease-out", fill: "forwards" }).finished;
      if (index < beatHold.length) await new Promise((resolve) => setTimeout(resolve, beatHold[index]));
      else await shown;
    }
    if (!scene || atDesk) return;
    canvas.getAnimations().forEach((animation) => animation.cancel());
    busy = false;
    delivering(false);
    show(current);
    setControls();
    remember();
    updateAmbient();
  }

  // One movement from the booth to the sheet, in three beats with the view
  // held on the booth for the first two: the envelope opens where it lies
  // (the clasp comes loose, the flap lifts, the sheet's edge shows); the open
  // envelope is carried off the counter to the visitor, its shadow left
  // behind; then the sheet slides out and the view settles on it, where the
  // inspection continues.
  async function deliver() {
    if (busy || !atDesk) return;
    movedOn = false;
    // Drawing in software, the scene needs seconds more before it is drawing
    // (its first frame took about 8 s at 1440 px, and the three moments
    // about 7 s more): a click before then goes to the file as without
    // WebGL, and the scene is let go.
    if (slow && realtime && framesLive < 2 && !reducedMotion.matches) dropScene();
    if (stage.getBoundingClientRect().top < -2) stage.scrollIntoView({ block: "start", behavior: reducedMotion.matches ? "auto" : "smooth" });
    if (realtime && !scene) {
      busy = true;
      status.textContent = text.preparingHint;
      await loadScene();
      if (scene) {
        await new Promise((resolve) => {
          const check = () => (live() || !scene ? resolve() : requestAnimationFrame(check));
          check();
        });
      }
      busy = false;
    }
    setDesk(false);
    phase = "out";
    face = "back";
    slide = 0;
    current = "";
    if (!live()) {
      // Without the scene: the HTML file inspection, one step at a time.
      useHtmlSteps();
      inspect();
      return;
    }
    if (!animated()) {
      // Reduced motion: straight to the readable sheet, no lightning.
      // Drawing too slowly: the three moments.
      return slow && !reducedMotion.matches ? deliverInBeats(0) : jump();
    }
    lastFrame = 0;
    move((line, to) => {
      to({ seal: 1 }, 0.75, "power1.inOut", 0);
      to({ flap: 1 }, 0.9, "power2.inOut", 0.5);
      // The sheet's top edge shows at the mouth, and stays out as it is carried.
      to({ slide: 0.2 }, 0.6, "power2.out", 1.3);
      // A moment on the open envelope, then it is carried to the visitor.
      to({ approach: 1 }, 2.0, "power2.inOut", 2.7);
      to({ reach: 1 }, 2.0, "sine.inOut", 2.7);
      to({ slide: 1 }, 1.6, "power2.inOut", 4.7);
      to({ view: 1 }, 2.2, "power2.inOut", 4.9);
      to({ shot: 1 }, 2.2, "power2.inOut", 4.9);
      to({ settle: 1 }, 0.7, "power1.out", 6.3);
      // The sheet fills the view and reads; a pause before the inspection
      // moves in on the line.
      line.call(() => delivering(false), null, 7.1);
      line.to({}, { duration: readPause() }, 7.1);
    }, { then: () => inspect() });
    carrying = timeline;
    delivering(true);
  }
  // While the file is on its way the scene has the whole view: no bar.
  function delivering(value) {
    specimen.toggleAttribute("data-specimen-delivering", value);
  }

  // Back to the booth: envelope, flap, sheet and view return together; the
  // scene comes back into view and keyboard focus returns to "Zarfı aç".
  function returnFocus() {
    stage.scrollIntoView({ block: "start", behavior: "auto" });
    second.focus({ preventScroll: true });
  }

  function backToDesk() {
    if (busy) return;
    timeline?.kill();
    delivering(false);
    hidePause();
    current = "";
    setDesk(true);
    phase = "sealed";
    face = "back";
    slide = 0;
    if (!live() || !animated()) {
      if (live()) {
        Object.assign(scene.state, desk);
        scene.invalidate();
      }
      show("");
      setControls();
      remember();
      updateAmbient();
      returnFocus();
      return;
    }
    move((line, to) => {
      to({ ...desk, yaw: 0, tilt: 0 }, 1.8, "power2.inOut", 0);
    });
    returnFocus();
  }

  // Rain, steam and lightning only while the booth can be seen.
  let stageVisible = false;
  const ambientWanted = () => stageVisible && !document.hidden && !reducedMotion.matches && atDesk;
  function updateAmbient() {
    scene?.setAmbient?.(ambientWanted());
  }

  first.addEventListener("click", async () => {
    await sceneSettled();
    if (phase === "sealed") turn();
    else if (phase === "open") pullOut();
    else inspect();
  });
  second.addEventListener("click", async () => {
    if (atDesk) return deliver();
    await sceneSettled();
    if (phase === "sealed") openEnvelope();
    else if (phase === "open") closeEnvelope();
  });
  // The report is further down the page; the document stays as it is. The
  // anchor navigates natively (history entry, :target highlight, Back). With
  // motion allowed, an amber copy of the finding stays where it was across the
  // jump and settles on the report's finding.
  report.addEventListener("click", (event) => {
    remember();
    const proof = document.querySelector("[data-report-proof]");
    const destination = proof?.querySelector("[data-report-finding]");
    const source = specimen.querySelector("[data-specimen-finding] code");
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey ||
        reducedMotion.matches || !destination || !source || !source.animate) return;
    event.preventDefault();
    const from = source.getBoundingClientRect();
    const ghost = document.createElement("span");
    ghost.className = "finding-ghost";
    ghost.setAttribute("aria-hidden", "true");
    ghost.textContent = source.textContent;
    ghost.style.left = `${from.left}px`;
    ghost.style.top = `${from.top}px`;
    ghost.style.fontSize = getComputedStyle(source).fontSize;
    document.body.append(ghost);
    proof.setAttribute("data-handoff", "");
    if (window.location.hash === "#reports") document.getElementById("reports").scrollIntoView();
    else window.location.hash = "reports";
    const to = destination.getBoundingClientRect();
    const toSize = getComputedStyle(destination).fontSize;
    const flight = ghost.animate([
      { left: `${from.left}px`, top: `${from.top}px`, fontSize: ghost.style.fontSize },
      { left: `${to.left}px`, top: `${to.top}px`, fontSize: toSize },
    ], { duration: 620, easing: "cubic-bezier(0.3, 0, 0.2, 1)", fill: "forwards" });
    flight.finished.catch(() => {}).finally(() => {
      proof.removeAttribute("data-handoff");
      ghost.remove();
    });
  });
  restart.addEventListener("click", async () => {
    await sceneSettled();
    if (plate) return backToDesk();
    startOver();
  });
  pause.addEventListener("click", togglePause);
  more.addEventListener("click", () => {
    movedOn = true;
    const next = specimen.nextElementSibling;
    next.scrollIntoView({ block: "start", behavior: reducedMotion.matches ? "auto" : "smooth" });
    const heading = next.querySelector("h1, h2");
    heading.setAttribute("tabindex", "-1");
    heading.focus({ preventScroll: true });
    offerMore();
  });
  window.addEventListener("scroll", () => {
    if (movedOn || stage.getBoundingClientRect().bottom > window.innerHeight * 0.5) return;
    movedOn = true;
    offerMore();
  }, { passive: true });
  resetView.addEventListener("click", () => {
    resetOrbit();
    resetView.hidden = true;
  });
  reducedMotion.addEventListener("change", () => {
    if (live() && !reducedMotion.matches && !library) {
      loadLibrary().then((value) => { library = value; setControls(); }).catch(() => {});
    }
    // A paused inspection is not active but still unfinished.
    if (live() && (timeline?.isActive() || !pause.hidden)) timeline.progress(1);
    show(current);
    setControls();
  });

  // A stored open sheet cannot be shown before the scene is ready; the
  // static view shows the closest state until it is.
  specimen.dataset.specimenMode = "manual";
  show(current);
  setControls();
  status.hidden = false;

  setDesk(atDesk);
  show(current);
  new IntersectionObserver((entries) => {
    stageVisible = entries.some((entry) => entry.isIntersecting);
    updateAmbient();
  }).observe(stage);
  document.addEventListener("visibilitychange", updateAmbient);
  reducedMotion.addEventListener("change", updateAmbient);
  if (realtime) {
    const observer = new IntersectionObserver((entries) => {
      if (!entries.some((entry) => entry.isIntersecting)) return;
      observer.disconnect();
      loadScene();
    }, { rootMargin: "200px" });
    observer.observe(stage);
  } else {
    useHtmlSteps();
  }
}
