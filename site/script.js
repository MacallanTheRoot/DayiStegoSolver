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
