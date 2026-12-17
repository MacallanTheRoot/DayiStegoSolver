"use strict";

// DayıStegoSolver V2 — Inspection Window Controller & Archival Case File
const base = new URL("./", document.currentScript.src);
const gsapUrl = new URL("./assets/vendor/gsap-3.15.1.min.js", base);
const CASE_SECTIONS = new Set(["evidence", "report", "index", "install", "case-file"]);
const LEGACY_SECTIONS = new Map([["reports", "report"], ["security", "security"]]);

function caseTarget() {
  const hash = window.location.hash.slice(1);
  return LEGACY_SECTIONS.get(hash) || (CASE_SECTIONS.has(hash) ? hash : null);
}

function hasWebGL() {
  try {
    const c = document.createElement("canvas");
    return Boolean(c.getContext("webgl2") || c.getContext("webgl"));
  } catch {
    return false;
  }
}

function isSoftwareWebGL() {
  try {
    const gl = document.createElement("canvas").getContext("webgl");
    if (!gl) return false;
    let name = gl.getParameter(gl.RENDERER);
    if (name === "WebKit WebGL") {
      const dbg = gl.getExtension("WEBGL_debug_renderer_info");
      if (dbg) name = gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL);
    }
    gl.getExtension("WEBGL_lose_context")?.loseContext();
    return /SwiftShader|llvmpipe|softpipe|Basic Render/i.test(name);
  } catch {
    return false;
  }
}

function loadGsap() {
  if (window.gsap) return Promise.resolve(window.gsap);
  return new Promise((resolve, reject) => {
    const s = document.createElement("script");
    s.src = gsapUrl.href;
    s.onload = () => resolve(window.gsap);
    s.onerror = () => reject(new Error("GSAP load failed"));
    document.head.append(s);
  });
}

(function init() {
  const booth = document.querySelector("[data-booth-stage]");
  const caseFile = document.querySelector("[data-case-file]");
  const openBtn = document.querySelector("[data-open-envelope]");
  const skipBtn = document.querySelector("[data-skip-booth]");
  const returnBtn = document.querySelector("[data-return-booth]");
  const replayBtn = document.querySelector("[data-replay-handoff]");
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

  let scene = null;
  let scenePromise = null;
  let gsapLib = null;
  let tl = null;
  let handoff = null;
  let handoffTimer = null;
  let replayTimer = null;
  const software = isSoftwareWebGL();

  function cancelHandoff() {
    handoff = null;
    tl?.kill();
    tl = null;
    clearTimeout(handoffTimer);
    clearTimeout(replayTimer);
  }

  function showCaseFile(targetHash) {
    cancelHandoff();
    scene?.resetState();
    if (booth) {
      booth.removeAttribute("data-handoff");
      booth.hidden = true;
    }
    scene?.setAmbient(false);
    if (caseFile) caseFile.hidden = false;
    if (targetHash && document.getElementById(targetHash)) {
      document.getElementById(targetHash).scrollIntoView({ behavior: "auto", block: "start" });
      const h = document.getElementById(targetHash).querySelector("h1, h2, h3");
      if (h) {
        h.setAttribute("tabindex", "-1");
        h.focus({ preventScroll: true });
      }
    } else {
      window.scrollTo(0, 0);
      const firstH = caseFile?.querySelector("h1");
      if (firstH) {
        firstH.setAttribute("tabindex", "-1");
        firstH.focus({ preventScroll: true });
      }
    }
  }

  function showBooth() {
    cancelHandoff();
    clearTimeout(stampTimer);
    delete document.documentElement.dataset.directCase;
    if (window.location.hash) {
      history.replaceState(null, "", window.location.pathname + window.location.search);
    }
    if (caseFile) caseFile.hidden = true;
    if (booth) {
      booth.hidden = false;
      booth.removeAttribute("data-handoff");
    }
    if (scene) {
      scene.resetState();
      scene.setAmbient(!reducedMotion.matches && !document.hidden);
    }
    if (openBtn) {
      openBtn.hidden = false;
      openBtn.disabled = false;
      openBtn.focus({ preventScroll: true });
    }
    if (skipBtn) {
      skipBtn.textContent = skipBtn.dataset.idleLabel;
    }
    window.scrollTo(0, 0);
  }

  async function ensureScene() {
    if (!booth || !hasWebGL() || navigator.connection?.saveData) return null;
    scenePromise ??= (async () => {
      const [{ createBoothSceneV2 }, lib] = await Promise.all([
        import(new URL("./scene-v2.js", base).href),
        reducedMotion.matches ? Promise.resolve(null) : loadGsap().catch(() => null),
      ]);
      gsapLib = lib;
      if (software && gsapLib?.ticker?.lagSmoothing) gsapLib.ticker.lagSmoothing(0);
      const compact = window.innerWidth <= 720 || window.innerHeight > window.innerWidth * 1.1;
      const s = await createBoothSceneV2(booth, {
        assetBase: new URL("./assets/", base),
        compact,
        software,
      });
      booth.dataset.scene = "ready";
      booth.__dayiV2Scene = s;
      s.setAmbient(!handoff && !reducedMotion.matches && !booth.hidden && !document.hidden);
      booth.addEventListener("booth-context-lost", () => {
        booth.removeAttribute("data-scene");
        delete booth.__dayiV2Scene;
        scene = null;
        scenePromise = null;
        s.dispose();
        if (handoff) showCaseFile("evidence");
      }, { once: true });
      scene = s;
      return s;
    })().catch(() => null);
    return scenePromise;
  }

  async function runHandoff() {
    if (handoff || booth?.hidden) return;
    if (reducedMotion.matches) {
      showCaseFile("evidence");
      return;
    }
    const attempt = {};
    handoff = attempt;
    const s = await ensureScene();
    if (handoff !== attempt) return;
    if (!s || s !== scene || !gsapLib) {
      showCaseFile("evidence");
      return;
    }
    if (openBtn) openBtn.hidden = true;
    if (skipBtn) skipBtn.textContent = skipBtn.dataset.handoffLabel;
    s.setAmbient(false);
    s.resetState();

    tl = gsapLib.timeline({
      onUpdate: () => s.render(),
      onComplete: () => {
        if (booth) booth.dataset.handoff = "veil";
        handoffTimer = setTimeout(() => showCaseFile("evidence"), 260);
      },
    });
    tl.to(s.state, { gaze: 1, duration: 0.32, ease: "power2.out" }, 0);
    tl.to(s.state, { reach: 1, duration: 0.42, ease: "power2.inOut" }, 0);
    tl.to(s.state, { push: 1, duration: 0.45, ease: "power2.out" }, 0.4);
    tl.to(s.state, { withdraw: 1, duration: 0.52, ease: "power2.inOut" }, 0.84);
    tl.to(s.state, { gaze: 0.35, duration: 0.55, ease: "power1.inOut" }, 0.95);
    tl.to(s.state, { clasp: 1, duration: 0.55, ease: "power2.out" }, 0.9);
    tl.to(s.state, { flap: 1, duration: 0.78, ease: "power2.inOut" }, 1.22);
    tl.to(s.state, { extract: 1, duration: 0.85, ease: "power2.out" }, 1.85);
    tl.to(s.state, { handoff: 1, duration: 1.15, ease: "power2.inOut" }, 2.55);
  }

  // Direct entry check (#evidence, #report, #index, #install)
  const initialHash = caseTarget();
  if (initialHash) {
    showCaseFile(initialHash);
  } else {
    if (caseFile) caseFile.hidden = true;
    ensureScene();
  }

  openBtn?.addEventListener("click", runHandoff);
  document.querySelector(".brand-lockup")?.addEventListener("click", (e) => {
    e.preventDefault();
    showCaseFile("evidence");
  });
  skipBtn?.addEventListener("click", (e) => {
    e.preventDefault();
    showCaseFile("evidence");
  });
  returnBtn?.addEventListener("click", showBooth);
  replayBtn?.addEventListener("click", () => {
    resetStamp();
    showBooth();
    replayTimer = setTimeout(runHandoff, 80);
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && booth && !booth.hidden) {
      e.preventDefault();
      showCaseFile("evidence");
    }
  });
  document.addEventListener("visibilitychange", () => {
    if (scene && booth && !booth.hidden && !handoff) {
      scene.setAmbient(!document.hidden && !reducedMotion.matches);
    }
  });
  window.addEventListener("hashchange", () => {
    const h = caseTarget();
    if (h && (caseFile?.hidden || LEGACY_SECTIONS.has(window.location.hash.slice(1)))) {
      showCaseFile(h);
    }
  });

  // --- View 01: Interactive 4-Step Forensic Loupe + Rubber Inspection Stamp ---
  const loupeBoard = document.querySelector("[data-loupe-board]");
  const stepBtns = [...document.querySelectorAll("[data-loupe-step]")];
  const loupePlay = document.querySelector("[data-loupe-play]");
  const loupeStatus = document.querySelector("[data-loupe-status]");
  const stampZone = document.querySelector("[data-stamp-zone]");
  let loupeTimer = null;
  let stampTimer = null;
  let caseStamped = false;
  let currentStep = 1;

  function resetStamp() {
    caseStamped = false;
    clearTimeout(stampTimer);
    stampTimer = null;
    if (stampZone) stampZone.dataset.stamp = "idle";
  }

  function triggerStamp() {
    if (caseStamped || !stampZone) return;
    caseStamped = true;
    clearTimeout(stampTimer);
    if (reducedMotion.matches) {
      stampZone.dataset.stamp = "settled";
      return;
    }
    stampZone.dataset.stamp = "stamping";
    stampTimer = setTimeout(() => {
      if (stampZone) stampZone.dataset.stamp = "settled";
    }, 760);
  }

  function setLoupeStep(n) {
    currentStep = n;
    if (loupeBoard) loupeBoard.dataset.step = String(n);
    stepBtns.forEach((b) => b.setAttribute("aria-pressed", String(Number(b.dataset.loupeStep) === n)));
    const active = stepBtns.find((b) => Number(b.dataset.loupeStep) === n);
    if (loupeStatus && active) loupeStatus.textContent = active.dataset.desc || active.textContent;
    if (n === 4) triggerStamp();
  }

  stepBtns.forEach((b) => b.addEventListener("click", () => {
    clearInterval(loupeTimer);
    loupeTimer = null;
    if (loupePlay) loupePlay.textContent = loupePlay.dataset.playLabel;
    setLoupeStep(Number(b.dataset.loupeStep));
  }));

  loupePlay?.addEventListener("click", () => {
    if (loupeTimer) {
      clearInterval(loupeTimer);
      loupeTimer = null;
      loupePlay.textContent = loupePlay.dataset.playLabel;
      return;
    }
    resetStamp();
    setLoupeStep(1);
    loupePlay.textContent = loupePlay.dataset.pauseLabel;
    loupeTimer = setInterval(() => {
      if (currentStep >= 4) {
        clearInterval(loupeTimer);
        loupeTimer = null;
        loupePlay.textContent = loupePlay.dataset.playLabel;
      } else {
        setLoupeStep(currentStep + 1);
      }
    }, 1100);
  });

  // --- View 02: Playable Terminal Capture ---
  const term = document.querySelector("[data-terminal]");
  if (term) {
    const lines = [...term.querySelectorAll(".terminal-log li")];
    const playBtn = term.querySelector("[data-term-play]");
    let idx = lines.length;
    let tmr = null;
    const renderTerm = (n) => lines.forEach((li, i) => li.classList.toggle("dim", i >= n));
    playBtn?.addEventListener("click", () => {
      if (tmr) {
        clearInterval(tmr);
        tmr = null;
        renderTerm(lines.length);
        playBtn.textContent = playBtn.dataset.replayLabel;
        return;
      }
      idx = 1;
      renderTerm(idx);
      playBtn.textContent = playBtn.dataset.stopLabel;
      tmr = setInterval(() => {
        idx += 1;
        renderTerm(idx);
        if (idx >= lines.length) {
          clearInterval(tmr);
          tmr = null;
          playBtn.textContent = playBtn.dataset.replayLabel;
        }
      }, 360);
    });
  }

  // --- View 03: Browsable 22-Plugin Registry Search ---
  const searchInput = document.querySelector("[data-catalog-search]");
  const groups = [...document.querySelectorAll(".catalog-group")];
  const matchCount = document.querySelector("[data-catalog-matches]");
  searchInput?.addEventListener("input", () => {
    const locale = document.documentElement.lang;
    const q = searchInput.value.trim().toLocaleLowerCase(locale);
    let shown = 0;
    groups.forEach((grp) => {
      const items = [...grp.querySelectorAll(".catalog-entries li")];
      const phase = grp.querySelector("summary > span").textContent.toLocaleLowerCase(locale);
      const phaseMatches = phase.includes(q);
      let grpVis = 0;
      items.forEach((li) => {
        const hit = phaseMatches || li.textContent.toLocaleLowerCase(locale).includes(q);
        li.hidden = !hit;
        if (hit) { grpVis += 1; shown += 1; }
      });
      grp.hidden = grpVis === 0;
      if (q && grpVis > 0) grp.open = true;
    });
    if (matchCount) matchCount.textContent = `${shown}`;
  });

  // --- View 04: Install Tabs & Copy Buttons ---
  const tabBtns = [...document.querySelectorAll("[data-install-tab]")];
  const panels = [...document.querySelectorAll("[data-install-panel]")];
  tabBtns.forEach((btn) => btn.addEventListener("click", () => {
    const target = btn.dataset.installTab;
    tabBtns.forEach((b) => b.setAttribute("aria-pressed", String(b === btn)));
    panels.forEach((p) => { p.hidden = p.dataset.installPanel !== target; });
  }));

  const copyStatus = document.querySelector("[data-copy-status]");
  document.querySelectorAll("[data-copy-btn]").forEach((btn) => {
    btn.dataset.idleLabel ??= btn.textContent;
    btn.addEventListener("click", async () => {
      const code = btn.parentElement?.querySelector("code")?.textContent || "";
      let copied = false;
      try {
        await navigator.clipboard.writeText(code);
        copied = true;
      } catch {
        const ta = document.createElement("textarea");
        ta.value = code;
        ta.setAttribute("readonly", "");
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.append(ta);
        ta.select();
        try { copied = document.execCommand("copy"); } catch {}
        ta.remove();
      }
      if (!copied) return;
      clearTimeout(btn._copyTimer);
      btn.textContent = btn.dataset.copiedLabel;
      if (copyStatus) copyStatus.textContent = btn.dataset.copiedAnnouncement;
      btn._copyTimer = setTimeout(() => { btn.textContent = btn.dataset.idleLabel; }, 1600);
    });
  });

  // Active nav marker on scroll and click
  const navLinks = [...document.querySelectorAll(".case-nav a")];
  const navTargets = navLinks.map((a) => document.getElementById(a.hash.slice(1)));
  navLinks.forEach((link) => {
    link.addEventListener("click", () => {
      navLinks.forEach((a) => { a.dataset.active = String(a === link); });
    });
  });
  window.addEventListener("scroll", () => {
    if (caseFile?.hidden) return;
    if (window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 24) {
      navLinks.forEach((a, i) => { a.dataset.active = String(i === navTargets.length - 1); });
      return;
    }
    const y = window.innerHeight * 0.35;
    let active = 0;
    navTargets.forEach((el, i) => {
      if (el && el.getBoundingClientRect().top <= y) active = i;
    });
    navLinks.forEach((a, i) => { a.dataset.active = String(i === active); });
  }, { passive: true });
})();
