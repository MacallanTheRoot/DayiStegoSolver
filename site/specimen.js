"use strict";

const replayLibrary = new URL("./assets/vendor/gsap-3.15.1.min.js", document.currentScript.src);

for (const specimen of document.querySelectorAll("[data-specimen]")) {
  const replay = specimen.querySelector("[data-specimen-replay]");
  const label = replay.lastElementChild;
  const animatedLabel = label.textContent;
  const status = specimen.querySelector("[data-specimen-status]");
  const labels = new Map([...specimen.querySelector("[data-specimen-labels]").children]
    .map((item) => [item.dataset.step, item.textContent]));
  const manualSteps = ["input", "pattern", "finding"];
  const animatedSteps = ["excerpt", "pattern", "decoder", "finding"];
  const evidence = Object.fromEntries([...manualSteps, "detector"].map((step) =>
    [step, specimen.querySelector(`[data-specimen-${step}]`)]));
  const staticView = window.matchMedia("(prefers-reduced-motion: reduce), (max-width: 45rem)");
  let library;
  let timeline;
  let current = "";
  let loading = false;
  let manual = staticView.matches;

  function show(step) {
    current = step;
    specimen.dataset.specimenStep = step;
    const active = { excerpt: "pattern", decoder: "detector" }[step] ?? step;
    for (const [name, region] of Object.entries(evidence)) {
      if (name === active) region.setAttribute("aria-current", "step");
      else region.removeAttribute("aria-current");
    }
    const steps = manual ? manualSteps : animatedSteps;
    const index = steps.indexOf(step);
    const annotation = manual && step === "pattern" ? "decoder" : step;
    status.textContent = index < 0
      ? (manual ? status.dataset.staticHint : status.dataset.readyHint)
      : `${index + 1}/${steps.length} · ${labels.get(annotation)}`;
  }

  function setMotionMode(useManual) {
    timeline?.pause(0);
    manual = useManual;
    specimen.dataset.specimenMode = manual ? "manual" : "animated";
    show("");
    label.textContent = manual ? replay.dataset.reducedLabel : animatedLabel;
  }

  function loadLibrary() {
    return new Promise((resolve, reject) => {
      const script = document.createElement("script");
      script.src = replayLibrary.href;
      script.addEventListener("load", () => resolve(window.gsap));
      script.addEventListener("error", () => {
        script.remove();
        reject();
      });
      document.head.append(script);
    });
  }

  function createTimeline() {
    const flat = specimen.querySelector(".specimen-flat");
    const trace = specimen.querySelector(".specimen-trace");
    const sentence = document.createElement("code");
    sentence.className = "specimen-flat-line";
    sentence.textContent = evidence.pattern.querySelector("[data-specimen-line]").textContent;
    const markers = evidence.pattern.querySelector(".specimen-glyphs").cloneNode(true);
    const legend = evidence.pattern.querySelector(".specimen-legend").cloneNode(true);
    flat.append(sentence, markers, legend);

    return library.timeline({ paused: true, defaults: { ease: "power2.inOut" } })
      .to(trace, { opacity: 1, duration: 0.32 }, 0)
      .to(flat, { opacity: 1, duration: 0.56 }, 0.62)
      .to(trace, { rotation: 0, duration: 0.56 }, 0.62)
      .call(() => show("pattern"), [], 1.18)
      .to(sentence, { opacity: 1, duration: 0.24 }, 1.18)
      .to(markers, { opacity: 1, duration: 0.32 }, 1.18)
      .to(legend, { opacity: 1, duration: 0.32 }, 1.34)
      .call(() => show("decoder"), [], 3.28)
      .to(trace, { opacity: 0.75, duration: 0.36 }, 3.28)
      .call(() => show("finding"), [], 4.25)
      .to(trace, { opacity: 0.53, duration: 0.48 }, 4.25);
  }

  function nextStep() {
    show(manualSteps[(manualSteps.indexOf(current) + 1) % manualSteps.length]);
  }

  replay.addEventListener("click", async () => {
    if (manual) {
      nextStep();
      return;
    }
    if (loading) return;
    loading = true;
    try {
      library ??= await loadLibrary();
      if (!manual) {
        timeline ??= createTimeline();
        timeline.restart();
        show("excerpt");
      }
    } catch {
      setMotionMode(true);
      nextStep();
    } finally {
      loading = false;
    }
  });

  staticView.addEventListener("change", () => setMotionMode(staticView.matches));
  setMotionMode(staticView.matches);
  status.hidden = false;
  replay.hidden = false;
}
