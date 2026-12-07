"""Render the versioned JSON report model as an offline HTML document."""

import base64
import hashlib
from html import escape
from typing import Any


_STYLE = """:root { color-scheme: light; }
body { margin: 0; background: #f1f5f9; color: #172636; font: 1rem/1.55 system-ui, sans-serif; }
main { max-width: 62rem; margin: auto; padding: clamp(1rem, 4vw, 3rem); overflow-wrap: anywhere; }
header { border-top: .35rem solid #14665c; padding-top: 1.2rem; }
h1 { font-size: clamp(1.8rem, 5vw, 2.6rem); letter-spacing: -.035em; margin: 0; }
h2 { font-size: 1.25rem; margin: 0 0 .8rem; }
h3 { font-size: 1rem; margin: 0; }
p { margin: .4rem 0; }
section { margin-top: 1.1rem; padding: 1.15rem; border: 1px solid #cfd9e3;
    background: white; border-radius: .6rem; }
article + article, details + details { border-top: 1px solid #cfd9e3; margin-top: .8rem; padding-top: .8rem; }
dl { margin: .65rem 0 0; display: grid; grid-template-columns: minmax(0, 10rem) minmax(0, 1fr); gap: .25rem .8rem; }
dt { color: #45596c; font-weight: 600; }
dd { margin: 0; }
ul { padding-left: 1.35rem; margin: .4rem 0; }
summary { cursor: pointer; font-weight: 600; }
pre { padding: .65rem; background: #f1f5f9; border-radius: .3rem; white-space: pre-wrap; }
code, pre { font-family: ui-monospace, monospace; }
.confidence { display: inline-block; font-size: .86rem; font-weight: 650;
    padding: .04rem .55rem; border-radius: 1rem; background: #edf1f5; color: #35485a; }
.confirmed { background: #d9f2e8; color: #115440; }
.likely { background: #fff0cd; color: #664500; }
.possible { background: #e8e9fb; color: #39337b; }
@media (max-width: 34rem) { dl { grid-template-columns: minmax(0, 1fr); } dd { margin-bottom: .25rem; } }
@media print { body { background: white; } main { max-width: none; padding: 0; } }
"""
_STYLE_HASH = base64.b64encode(hashlib.sha256(_STYLE.encode("utf-8")).digest()).decode("ascii")
_CONFIDENCE = {"confirmed": "Confirmed", "likely": "Likely", "possible": "Possible"}
_SCAN_STATUS = {
    "completed": "Completed",
    "early_stopped": "Stopped after a reported flag",
    "cancelled": "Cancelled · partial results",
    "failed": "Failed · partial results",
}


def _text(value: object) -> str:
    # POSIX filenames can contain surrogate-escaped bytes. Display them as
    # escapes so the publisher can still encode the whole report as UTF-8.
    text = str(value).replace("\x00", r"\x00").encode("utf-8", errors="backslashreplace").decode("utf-8")
    return escape(text, quote=True)


def _badge(confidence: str | None) -> str:
    if confidence in _CONFIDENCE:
        return f'<span class="confidence {confidence}">{_CONFIDENCE[confidence]}</span>'
    return '<span class="confidence">Unclassified</span>'


def _fields(*items: tuple[str, object]) -> str:
    return "<dl>" + "".join(
        f"<dt>{label}</dt><dd>{_text(value)}</dd>" for label, value in items if value is not None
    ) + "</dl>"


def _section(title: str, entries: list[str], empty: str = "") -> str:
    body = "\n".join(entries) if entries else f"<p>{empty}</p>"
    return f"<section><h2>{title}</h2>\n{body}\n</section>"


def _flag_findings(payload: dict[str, Any]) -> str:
    classification = payload.get("flag_confidence", {})
    entries = []
    for flag in payload["all_flags_found"]:
        observation = classification.get(flag, {})
        items = []
        for evidence in observation.get("evidence", ()):
            chain = evidence["decoder_chain"]
            if "ocr-repair" in chain:
                kind = "OCR-repaired candidate"
            elif evidence["kind"] == "ocr":
                kind = "OCR observation"
            else:
                kind = "Direct pattern match"
            source = _text(evidence["source"])
            tool = _text(evidence["tool"])
            trail = " → ".join(f"<code>{_text(step)}</code>" for step in chain)
            trail_html = f" · Decoder chain {trail}" if trail else ""
            items.append(
                f'<li>{_badge(evidence["normalized_confidence"])} {kind} · {tool} · {source}{trail_html}</li>'
            )
        if not items:
            items = [f"<li>{_text(source)}</li>" for source in payload["flag_attribution"].get(flag, ())]
        observations = "<ul>" + "".join(items) + "</ul>" if items else ""
        entries.append(
            f'<article><h3><code>{_text(flag)}</code> {_badge(observation.get("normalized_confidence"))}</h3>'
            f"{observations}</article>"
        )
    return _section("Flag findings", entries, "No flags recorded.")


def _passive_hints(payload: dict[str, Any]) -> str:
    entries = [
        f'<article><h3>{_text(item["type"])} {_badge(item.get("normalized_confidence"))}</h3>'
        f'<pre>{_text(item["preview"])}</pre>'
        + _fields(("Source", item["source"]), ("Decoded preview", item["decoded_preview"]))
        + "</article>"
        for item in payload["artifacts_found"]
    ]
    return _section("Passive hints", entries, "No passive hints recorded.")


def _provenance(payload: dict[str, Any]) -> str:
    observations = payload.get("artifact_provenance") or {}
    entries = []
    for artifact in observations.get("artifacts", ()):
        parent = artifact["parent"]
        entries.append(
            f'<article><h3><code>{_text(artifact["path"])}</code></h3>'
            + _fields(
                ("Status", artifact["status"]), ("Producing plugin", artifact["plugin_id"]),
                ("Method", artifact["method"]), ("SHA-256", artifact["sha256"]),
                ("Size (bytes)", artifact["size_bytes"]),
                ("Immediate parent", "Parent not recorded" if parent is None else parent["kind"]),
                ("Parent path", parent["path"] if parent else None),
                ("Parent SHA-256", parent["sha256"] if parent else None),
            )
            + "</article>"
        )
    incomplete = observations.get("incomplete_plugins", ())
    if incomplete:
        entries.append(f'<p>Incomplete plugin observations · {_text(", ".join(incomplete))}</p>')
    return _section("Artifact provenance", entries, "No artifact provenance recorded.")


def _tool_results(payload: dict[str, Any]) -> str:
    entries = []
    for tool in payload["tool_results"]:
        statuses = [label for key, label in (
            ("skipped", "Skipped"), ("timed_out", "Timed out"), ("error", "Error"),
        ) if tool[key]]
        fields = _fields(
            ("Outcome", ", ".join(statuses) or "Result recorded"),
            ("Return code", tool["return_code"]), ("Elapsed (seconds)", tool["elapsed_seconds"]),
            ("Skip reason", tool["skip_reason"] or None),
        )
        previews = []
        for finding in tool["ocr_findings"]:
            previews.append(("OCR text", finding["text"]))
        for finding in tool["document_findings"]:
            previews.append(("Document text", finding["preview"] or finding["value"]))
        for finding in tool["qr_findings"]:
            previews.append(("QR payload", finding["payload_text"] or finding["payload_bytes_preview"]))
        previews.extend((("Standard output", tool["stdout"]), ("Standard error", tool["stderr"])))
        output = "".join(f"<h3>{label}</h3><pre>{_text(value)}</pre>" for label, value in previews if value)
        entries.append(f'<details><summary>{_text(tool["tool"])}</summary>{fields}{output}</details>')
    for plugin in payload.get("plugins_not_run") or ():
        entries.append(f'<p>{_text(plugin["plugin_id"])} · {_text(plugin["reason"])}</p>')
    return _section("Tool results", entries, "No tool results recorded.")


def render_html_report(payload: dict[str, Any]) -> str:
    """Render untrusted report values only as text, with no external resources."""
    meta = payload["meta"]
    mode = {True: "Full scan", False: "Default scan", None: "Not recorded"}[payload.get("full_scan")]
    integrity = meta.get("target_integrity") or {}
    fields = _fields(
        ("Target", meta["target_file"]),
        ("Scan status", _SCAN_STATUS.get(payload.get("scan_status"), "Not recorded")),
        ("Scan mode", mode), ("Flag pattern", meta["flag_pattern"]),
        ("Started", meta["started_at"]), ("Finished", meta["finished_at"]), ("Tool", meta["tool"]),
        ("Input integrity", integrity.get("status")), ("Observation scope", integrity.get("scope")),
        ("Input SHA-256", integrity.get("sha256")), ("Input size (bytes)", integrity.get("size_bytes")),
    )
    limits = [
        f'<p>{_text(item["tool"])} · {_text(item["source"])} · {_text(item["reason"])} · '
        f'{_text(item["action"])} · Limit {_text(item["limit"])} {_text(item["unit"])}</p>'
        for item in payload["analysis_limits"]
    ]
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'sha256-{_STYLE_HASH}'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dayı scan report</title>
<style>{_STYLE}</style>
</head>
<body>
<main>
<header>
<h1>Dayı scan report</h1>
{fields}
</header>
{_flag_findings(payload)}
{_passive_hints(payload)}
{_provenance(payload)}
{_section("Analysis limits", limits) if limits else ""}
{_tool_results(payload)}
</main>
</body>
</html>
"""
