"use strict";

const pageLanguage = document.documentElement.lang;
const currentURL = new URL(window.location.href);
const requestedLanguage = currentURL.searchParams.get("lang");

function languageURL(language) {
  const destination = new URL(language === "en" ? "./en.html" : "./", currentURL);
  if (language === "en") destination.searchParams.set("lang", "en");
  destination.hash = currentURL.hash;
  return destination;
}

if ((requestedLanguage === "tr" || requestedLanguage === "en") && requestedLanguage !== pageLanguage) {
  window.location.replace(languageURL(requestedLanguage));
} else {
  for (const link of document.querySelectorAll("a[data-language]")) {
    const language = link.dataset.language;
    const button = document.createElement("button");
    button.type = "button";
    button.lang = language;
    button.textContent = link.textContent;
    button.setAttribute("aria-pressed", String(language === pageLanguage));
    button.addEventListener("click", () => {
      if (language !== pageLanguage) {
        currentURL.hash = window.location.hash;
        window.location.assign(languageURL(language));
      }
    });
    link.replaceWith(button);
  }
}

// Commands copy with a visible and announced result.
const copyStatus = document.querySelector("[data-copy-status]");
if (copyStatus && navigator.clipboard) {
  const labels = copyStatus.dataset;
  // Shared by every button, so only the latest copy clears the status.
  let statusTimer;
  for (const block of document.querySelectorAll("pre[data-copy]")) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "copy-button";
    button.textContent = labels.copyLabel;
    const step = block.closest("li").querySelector("h3").textContent;
    button.setAttribute("aria-label", `${labels.copyLabel}: ${step}`);
    let timer;
    button.addEventListener("click", async () => {
      window.clearTimeout(timer);
      try {
        await navigator.clipboard.writeText(block.querySelector("code").textContent);
        button.textContent = labels.copiedLabel;
        button.setAttribute("data-copied", "");
        copyStatus.textContent = `${labels.copiedLabel}: ${step}`;
      } catch {
        copyStatus.textContent = labels.copyFailed;
      }
      timer = window.setTimeout(() => {
        button.textContent = labels.copyLabel;
        button.removeAttribute("data-copied");
      }, 2400);
      // Cleared when this copy completes, so an earlier pending copy's
      // timer cannot outlive it.
      window.clearTimeout(statusTimer);
      statusTimer = window.setTimeout(() => { copyStatus.textContent = ""; }, 2400);
    });
    const wrap = document.createElement("div");
    wrap.className = "command-wrap";
    block.before(wrap);
    wrap.append(block, button);
  }
}

// The header lies over the opening scene; on wide screens it docks as a
// bar once the scene has scrolled away.
const siteHeader = document.querySelector(".site-header");
const openingStage = document.querySelector("[data-specimen-stage]");
if (siteHeader && openingStage && "IntersectionObserver" in window) {
  new IntersectionObserver(([entry]) => {
    siteHeader.toggleAttribute("data-docked", !entry.isIntersecting);
  }, { rootMargin: `-${Math.round(siteHeader.offsetHeight)}px 0px 0px 0px` }).observe(openingStage);
}
