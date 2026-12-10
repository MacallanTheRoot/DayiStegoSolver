"use strict";

const replayLibrary = new URL("./assets/vendor/gsap-3.15.1.min.js", document.currentScript.src);

for (const specimen of document.querySelectorAll("[data-specimen]")) {
  const replay = specimen.querySelector("[data-specimen-replay]");
  const label = replay.lastElementChild;
  const animatedLabel = label.textContent;
  const status = specimen.querySelector("[data-specimen-status]");
  const labels = [...specimen.querySelector("[data-specimen-labels]").children];
  const stages = ["input", "pattern", "finding"].map((stage) =>
    specimen.querySelector(`[data-specimen-${stage}]`));
  const image = specimen.querySelector(".specimen-image img");
  const staticView = window.matchMedia("(prefers-reduced-motion: reduce), (max-width: 45rem)");
  let library;
  let timeline;
  let current = -1;
  let loading = false;

  function show(index) {
    current = index;
    stages.forEach((stage, position) => {
      if (index === position) stage.setAttribute("aria-current", "step");
      else stage.removeAttribute("aria-current");
    });
    status.textContent = labels[index]?.textContent ?? "";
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
          .call(() => show(1), [], 0.45)
          .to(image, { scale: 1.15, duration: 0.48 }, 0.45)
          .call(() => show(2), [], 1.22)
          .to(image, { scale: 1, duration: 0.45 }, 1.22);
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
  replay.hidden = false;
}
