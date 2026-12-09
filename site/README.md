# Dayı Stego Solver site

The static site starts in Turkish at `index.html`. English is available
at `en.html` and via `?lang=en` from the Turkish entry. With JavaScript
disabled, the language links still open the static documents. Use the same
section IDs in both languages so the switcher preserves the location.

Assets use paths relative to these documents. Links to project documentation
lead to the GitHub repository. Keep the contents under a repository prefix
when previewing to check the same route shape as Pages.

```sh
preview=$(mktemp -d)
mkdir "$preview/DayiStegoSolver"
cp site/index.html site/en.html site/styles.css site/script.js "$preview/DayiStegoSolver/"
cp -R site/assets "$preview/DayiStegoSolver/"
python3 -m http.server 8000 --bind 127.0.0.1 --directory "$preview"
```

Open `http://127.0.0.1:8000/DayiStegoSolver/`. The two HTML documents have
matching landmarks and content sections. When editing, check the language
switch and skip link with the keyboard, visit both document URLs without
JavaScript, and check mobile overflow. Use the
[content inventory](content-inventory.md) and [design tokens](DESIGN.md)
when adding copy or changing components.
