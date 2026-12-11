"""Generate the static Pages catalog from Dayı's CLI plugin inspection."""
from __future__ import annotations

import argparse
from html import escape
import json
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
SOURCE_BASE = "https://github.com/MacallanTheRoot/DayiStegoSolver/blob/main/"
START = "          <!-- catalog:begin -->\n"
END = "          <!-- catalog:end -->"
FIELDS = (
    "plugin_id",
    "phase",
    "priority",
    "requires_wordlist",
    "requires_mini_wordlist",
    "contributes_to_mini_wordlist",
    "skip_if_phase_succeeded",
    "skip_if_plugins_succeeded",
    "has_custom_success_evaluator",
    "module",
    "required_executables",
    "required_python_modules",
)
PHASE_LABELS = {
    "CONCURRENT": ("İlk analiz", "Initial analysis"),
    "ARCHIVE": ("Arşivler ve takip analizi", "Archives and follow-up analysis"),
    "MINI_BRUTE_FORCE": ("Küçük parola listesi", "Small password list"),
    "MAIN_PRIMARY": ("Ana parola listesi", "Main wordlist"),
    "MAIN_FALLBACK": ("Yedek parola denemesi", "Wordlist fallback"),
    "MAIN_FINAL": ("Son parola denemesi", "Final wordlist attempt"),
}


def read_catalog() -> dict:
    result = subprocess.run(
        [sys.executable, "-m", "dayi", "plugins", "list", "--json"],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        encoding="utf-8",
        check=True,
    )
    report = json.loads(result.stdout)
    if report["schema_version"] != 1 or report["issue_count"] or report["issues"]:
        raise ValueError("The plugin registry must have schema version 1 and no discovery issues.")
    if not report["plugin_count"] or report["plugin_count"] != len(report["plugins"]):
        raise ValueError("The reported plugin count does not match the registry entries.")
    plugins = []
    seen = set()
    for record in report["plugins"]:
        plugin = {field: record[field] for field in FIELDS}
        plugin_id = plugin["plugin_id"]
        module = plugin["module"]
        if plugin_id in seen or plugin["phase"] not in PHASE_LABELS:
            raise ValueError(f"Duplicate plugin or unlocalized phase in {plugin_id!r}.")
        if not isinstance(module, str) or not re.fullmatch(r"dayi\.tools(?:\.[A-Za-z_][A-Za-z0-9_]*)+", module):
            raise ValueError(f"No built-in source module for {plugin_id!r}.")
        if not (ROOT / (module.replace(".", "/") + ".py")).is_file():
            raise ValueError(f"Missing source file for {plugin_id!r}.")
        seen.add(plugin_id)
        plugins.append(plugin)
    return {
        "registry_schema_version": report["schema_version"],
        "plugin_count": len(plugins),
        "plugins": plugins,
    }


def render_catalog(catalog: dict, language: str) -> str:
    turkish = language == "tr"
    requires = "Gerekenler" if turkish else "Requires"
    lines = []
    groups: dict[str, list[dict]] = {}
    for plugin in catalog["plugins"]:
        groups.setdefault(plugin["phase"], []).append(plugin)
    for phase, members in groups.items():
        label = PHASE_LABELS[phase][0 if turkish else 1]
        lines.extend([
            '          <details class="catalog-group">',
            f'            <summary><span>{label}</span> <span class="catalog-count">{len(members)} {"eklenti" if turkish else "plugin" if len(members) == 1 else "plugins"}</span></summary>',
            '            <ul class="catalog-entries" role="list">',
        ])
        for plugin in members:
            path = plugin["module"].replace(".", "/") + ".py"
            source = f"{SOURCE_BASE}{path}"
            plugin_id = escape(plugin["plugin_id"])
            requirements = [
                f"<code>{escape(item)}</code>"
                for item in (*plugin["required_executables"], *plugin["required_python_modules"])
            ]
            if plugin["requires_wordlist"]:
                requirements.append("Ana parola listesi" if turkish else "Main wordlist")
            if plugin["requires_mini_wordlist"]:
                requirements.append("Küçük parola listesi" if turkish else "Small wordlist")
            notes = []
            for skipped_phase in plugin["skip_if_phase_succeeded"]:
                phase_label = PHASE_LABELS[skipped_phase][0 if turkish else 1]
                notes.append(f"{phase_label} aşaması başarılı olursa atlanır" if turkish
                             else f"Skipped if the {phase_label.lower()} stage succeeds")
            for skipped_plugin in plugin["skip_if_plugins_succeeded"]:
                name = f"<code>{escape(skipped_plugin)}</code>"
                notes.append(f"{name} başarılı olursa atlanır" if turkish else f"Skipped if {name} succeeds")
            if plugin["contributes_to_mini_wordlist"]:
                notes.append("Küçük parola listesine aday ekleyebilir" if turkish
                             else "Can add candidates to the small wordlist")
            detail = ", ".join(requirements)
            parts = [f'<a href="{source}"><code>{plugin_id}</code></a>', f'<span class="catalog-file">{escape(path)}</span>']
            if detail:
                parts.append(f'<span>{requires} {detail}</span>')
            if notes:
                parts.append(f'<span>{". ".join(notes)}.</span>')
            lines.append(f'              <li>{" ".join(parts)}</li>')
        lines.extend(["            </ul>", "          </details>"])
    return "\n".join(lines) + "\n"


def replace_catalog(document: str, catalog: str, filename: str) -> str:
    before, start, tail = document.partition(START)
    _, end, after = tail.partition(END)
    if not start or not end or document.count(START) != 1 or document.count(END) != 1:
        raise ValueError(f"Expected one catalog region in {filename}.")
    return before + start + catalog + end + after


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Fail if the committed catalog is stale.")
    options = parser.parse_args()
    try:
        catalog = read_catalog()
        outputs = {ROOT / "site/assets/plugins.json": json.dumps(catalog, ensure_ascii=False, indent=2) + "\n"}
        for filename, language in (("index.html", "tr"), ("en.html", "en")):
            path = ROOT / "site" / filename
            outputs[path] = replace_catalog(path.read_text(encoding="utf-8"), render_catalog(catalog, language), filename)
    except (KeyError, TypeError, ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f"Cannot build site catalog: {error}", file=sys.stderr)
        return 1

    stale = False
    for path, content in outputs.items():
        payload = content.encode("utf-8")
        if path.is_file() and path.read_bytes() == payload:
            continue
        if options.check:
            print(f"Stale catalog: {path.relative_to(ROOT)}. Run python3 scripts/build_site_catalog.py.", file=sys.stderr)
            stale = True
        else:
            path.write_bytes(payload)
    return int(stale)


if __name__ == "__main__":
    raise SystemExit(main())
