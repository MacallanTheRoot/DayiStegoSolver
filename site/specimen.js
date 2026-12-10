"use strict";

const replayLibrary = new URL("./assets/vendor/gsap-3.15.1.min.js", document.currentScript.src);

for (const specimen of document.querySelectorAll("[data-specimen]")) {
  const replay = specimen.querySelector("[data-specimen-replay]");
  const label = replay.lastElementChild;
  const animatedLabel = label.textContent;
  const status = specimen.querySelector("[data-specimen-status]");
  const labels = [...specimen.querySelector("[data-specimen-labels]").children];
  const stepNames = ["input", "pattern", "finding"];
  const stages = stepNames.map((stage) =>
    specimen.querySelector(`[data-specimen-${stage}]`));
  const image = specimen.querySelector(".specimen-image img");
  const staticView = window.matchMedia("(prefers-reduced-motion: reduce), (max-width: 45rem)");
  let library;
  let timeline;
  let current = -1;
  let loading = false;

  function show(index) {
    current = index;
    specimen.dataset.specimenStep = stepNames[index] ?? "";
    stages.forEach((stage, position) => {
      if (index === position) stage.setAttribute("aria-current", "step");
      else stage.removeAttribute("aria-current");
    });
    status.textContent = index < 0
      ? (staticView.matches ? status.dataset.staticHint : status.dataset.readyHint)
      : `${index + 1}/${stages.length} · ${labels[index].textContent}`;
  }

  function setMotionMode() {
    if (staticView.matches) {
      timeline?.pause(0);
      image.style.removeProperty("transform");
    }
    show(-1);
    label.textContent = staticView.matches ? replay.dataset.reducedLabel : animatedLabel;
  }

  function loadTimeline() {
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

  replay.addEventListener("click", async () => {
    if (staticView.matches) {
      show((current + 1) % stages.length);
      return;
    }
    if (loading) return;
    loading = true;
    try {
      library ??= await loadTimeline();
      if (!staticView.matches && library) {
        timeline ??= library.timeline({ paused: true, defaults: { ease: "power2.inOut" } })
          .call(() => show(1), [], 0.7)
          .to(image, { scale: 1.15, duration: 0.45 }, 0.7)
          .call(() => show(2), [], 2.05)
          .to(image, { scale: 1, duration: 0.45 }, 2.05);
        timeline.restart();
        show(0);
      } else {
        show((current + 1) % stages.length);
      }
    } catch {
      show((current + 1) % stages.length);
    } finally {
      loading = false;
    }
  });

  staticView.addEventListener("change", setMotionMode);
  setMotionMode();
  status.hidden = false;
  replay.hidden = false;
}
