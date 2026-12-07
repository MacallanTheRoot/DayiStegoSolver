"""Exercise HTML publication through the scan CLI and shared report model."""

import base64
import hashlib
import re
import sys
from functools import partial
from html.parser import HTMLParser
from pathlib import Path

import pytest

from dayi import cli, reporter, safe_output
from dayi.image_analysis import OCRFinding, OCRVariant
from dayi.provenance import ArtifactParent, ArtifactProvenance, ProvenanceObservations
from dayi.runner import DayiRunner
from dayi.safe_output import UnsafeOutputPathError
from dayi.scanner import ArtifactFinding
from dayi.tools._plugin import PluginContext, PluginPhase, PluginRegistry, ToolPlugin


class ReportPage(HTMLParser):
    def __init__(self, document: str) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.feed(document)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))


def test_scan_cli_writes_html_with_mixed_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    target = tmp_path / "mixed & sample.txt"
    target.write_text("CTF{direct}", encoding="utf-8")
    output = tmp_path / "report.html"
    output.write_text("previous report", encoding="utf-8")

    async def run(context: PluginContext) -> reporter.ToolResult:
        direct = context.flag_pattern.findall(context.target.read_text(encoding="utf-8"))
        repaired = "CTF{repaired}"
        repair_chain = ("ocr-repair",)
        return reporter.ToolResult(
            "synthetic_reader", [], 0, "", "", [*direct, repaired], 0.0,
            ocr_findings=[OCRFinding(
                "CTF[direct] CTF[repaired]", "CTF[direct] CTF[repaired]",
                "confirmed", 90.0, "synthetic image", OCRVariant("repair"),
                flags_found=(*direct, repaired),
                flag_decoder_chains=((direct[0], repair_chain), (repaired, repair_chain)),
            )],
            extracted_flags={"direct.txt": direct},
            artifacts_found=[ArtifactFinding("url", "https://example.invalid/hint", "strings")],
        )

    registry = PluginRegistry((ToolPlugin("synthetic_reader", PluginPhase.CONCURRENT, 1, run),))
    monkeypatch.setattr(cli, "DayiRunner", partial(DayiRunner, registry=registry))
    monkeypatch.setattr(cli, "build_integration", lambda **kwargs: None)
    monkeypatch.setattr(sys, "argv", [
        "dayi", "scan", str(target), "--format", "html", "-o", str(output), "--full-scan",
    ])
    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == 0
    output_log = capsys.readouterr().out
    assert str(output) in output_log
    assert f"{output}.html" not in output_log
    assert sorted(p.name for p in tmp_path.iterdir()) == [target.name, output.name]
    html = output.read_text(encoding="utf-8")
    assert "mixed &amp; sample.txt" in html
    assert "Full scan" in html
    assert 'class="confidence confirmed">Confirmed</span>' in html
    assert 'class="confidence likely">Likely</span>' in html
    assert 'class="confidence possible">Possible</span>' in html
    assert all(flag in html for flag in ("CTF{direct}", "CTF{repaired}"))
    assert html.count("<code>ocr-repair</code>") >= 2
    assert "direct.txt" in html
    assert "https://example.invalid/hint" in html


@pytest.mark.parametrize("alias", ["default", "extension", "symlink_input", "hardlink"])
def test_html_scan_preserves_input_when_output_aliases_it(
    alias: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    source = Path("dayi_rapor.html")
    original = b"CTF{keep_the_input}"
    source.write_bytes(original)
    target = source
    output_args: list[str] = []
    if alias == "extension":
        output_args = ["--output", "dayi_rapor.txt"]
    elif alias == "symlink_input":
        target = Path("scan-input.txt")
        target.symlink_to(source)
    elif alias == "hardlink":
        destination = Path("report.html")
        destination.hardlink_to(source)
        output_args = ["--output", str(destination)]
    original_paths = set(tmp_path.iterdir())

    monkeypatch.setattr(cli, "DayiRunner", partial(DayiRunner, registry=PluginRegistry(())))
    monkeypatch.setattr(cli, "build_integration", lambda **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["dayi", "scan", str(target), "--format", "html", *output_args])
    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == 1
    assert "tarama girdisi" in capsys.readouterr().out
    assert source.read_bytes() == original
    assert set(tmp_path.iterdir()) == original_paths
    if alias == "hardlink":
        assert Path("report.html").samefile(source)


def test_html_publication_checks_destination_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "input.txt"
    source.write_bytes(b"input bytes")
    destination = tmp_path / "report.html"
    report = reporter.ScanReport(str(source), "CTF", None, "start", "finish", [], [])
    original_check = safe_output._publish_checks

    def link_before_publication(parent_fd: int, name: str):
        destination.hardlink_to(source)
        return original_check(parent_fd, name)

    monkeypatch.setattr(safe_output, "_publish_checks", link_before_publication)
    with pytest.raises(UnsafeOutputPathError, match="protected input file"):
        reporter.write_report(report, destination, "html", protected_source=source)
    assert destination.samefile(source)
    assert source.read_bytes() == b"input bytes"
    assert sorted(p.name for p in tmp_path.iterdir()) == [source.name, destination.name]


def test_partial_report_snapshot_and_untrusted_text(tmp_path: Path) -> None:
    hostile = """<img src="https://example.invalid"> & 'text'"""
    report = reporter.ScanReport(
        hostile, "<pattern>", None, "start", "finish", [],
        [reporter.ToolResult(
            hostile, ["private command argument"], 0, "<stdout>", "<stderr>", [], 0.0,
            ocr_findings=[OCRFinding(
                "<extracted>", "<extracted>", "low", None, "image", OCRVariant("raw"),
            )],
        )],
        all_artifacts=[ArtifactFinding("text", hostile, "source", "<decoded>")],
        full_scan=False,
        scan_status="cancelled",
        artifact_provenance=ProvenanceObservations((
            ArtifactProvenance(
                "<child>.txt", "a" * 64, 4, "producer", "extraction", "observed",
                ArtifactParent("artifact", "<parent>.bin", "b" * 64),
            ),
            ArtifactProvenance(
                "missing.txt", None, None, "producer", "extraction", "unavailable", None,
            ),
        )),
        flag_confidence={},
    )
    reporter.write_report(report, tmp_path / "partial.data", "html")
    html = (tmp_path / "partial.html").read_text(encoding="utf-8")
    page = ReportPage(html)
    tags = {tag for tag, _ in page.tags}

    assert re.findall(r"<h[12]>(.*?)</h[12]>", html) == [
        "Dayı scan report", "Flag findings", "Passive hints", "Artifact provenance", "Tool results",
    ]
    assert "Cancelled" in html and "No flags recorded." in html
    assert hostile not in html
    assert '&lt;img src=&quot;https://example.invalid&quot;&gt; &amp; &#x27;text&#x27;' in html
    assert all(f"&lt;{text}&gt;" in html for text in ("pattern", "decoded", "extracted", "stdout", "stderr"))
    assert "&lt;parent&gt;.bin" in html and "&lt;child&gt;.txt" in html
    assert "a" * 64 in html and "b" * 64 in html
    assert "unavailable" in html and "Parent not recorded" in html
    assert "private command argument" not in html
    assert tags.isdisjoint({"img", "script", "iframe", "link", "base", "form"})
    assert not any({"href", "src"} & attrs.keys() for _, attrs in page.tags)
    policy, = [attrs["content"] for tag, attrs in page.tags
               if tag == "meta" and attrs.get("http-equiv") == "Content-Security-Policy"]
    css, = re.findall(r"<style>(.*?)</style>", html, re.DOTALL)
    digest = base64.b64encode(hashlib.sha256(css.encode("utf-8")).digest()).decode("ascii")
    assert policy is not None
    assert "default-src 'none'" in policy
    assert f"style-src 'sha256-{digest}'" in policy


def test_empty_legacy_report_and_safe_publication(tmp_path: Path) -> None:
    report = reporter.ScanReport("empty", "CTF", None, "start", "finish", [], [])
    destination = tmp_path / "empty.html"
    sentinel = tmp_path / "sentinel"
    sentinel.write_text("keep", encoding="utf-8")
    destination.symlink_to(sentinel)
    with pytest.raises(UnsafeOutputPathError):
        reporter.write_report(report, destination, "html")
    assert destination.is_symlink()
    assert sentinel.read_text(encoding="utf-8") == "keep"

    destination.unlink()
    reporter.write_report(report, destination, "html")
    html = destination.read_text(encoding="utf-8")
    assert "Not recorded" in html
    assert "No flags recorded." in html
    assert "No passive hints recorded." in html
    assert "No artifact provenance recorded." in html
    assert "No tool results recorded." in html
