"""Exercise language selection at the CLI and keep report data independent of it."""

import json
import os
import subprocess
import sys
from functools import partial
from importlib.resources import files
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from dayi import cli
from dayi.messages import message_mode
from dayi.reporter import ToolResult
from dayi.runner import DayiRunner
from dayi.tools._plugin import PluginContext, PluginPhase, PluginRegistry, ToolPlugin


_PACKAGE_ROOT = Path(cli.__file__).resolve().parents[1]


def _invoke(tmp_path: Path, *args: str, language: str | None = None) -> subprocess.CompletedProcess[str]:
    # Avoid ambient Dayı configuration, including notification credentials.
    env = {"PATH": os.defpath, "PYTHONPATH": str(_PACKAGE_ROOT), "PYTHONUTF8": "1"}
    if language is not None:
        env["DAYI_LANG"] = language
    return subprocess.run(
        [sys.executable, "-m", "dayi", *args],
        cwd=tmp_path, env=env, capture_output=True, text=True, encoding="utf-8", timeout=20,
    )


@pytest.mark.parametrize(("options", "environment", "expected"), [
    ((), None, "diye bir dosya yok ortada"),
    ((), " EN ", "Input file not found:"),
    ((), "tr", "diye bir dosya yok ortada"),
    ((), "unsupported", "diye bir dosya yok ortada"),
    (("--lang", "tr"), "en", "diye bir dosya yok ortada"),
    (("--neutral",), "en", "Girdi dosyası bulunamadı:"),
    (("--lang=en", "--neutral"), "tr", "Input file not found:"),
    (("--lang=tr", "--neutral"), None, "Girdi dosyası bulunamadı:"),
])
def test_language_precedence(
    tmp_path: Path, options: tuple[str, ...], environment: str | None, expected: str,
) -> None:
    target = "missing {input} %.txt"
    result = _invoke(tmp_path, *options, "scan", target, language=environment)
    assert result.returncode == 1
    assert expected in result.stdout
    assert target in result.stdout
    if expected.endswith(":"):
        assert "yeğenim" not in result.stdout.casefold()
    assert result.stderr == ""


@pytest.mark.parametrize(("args", "language", "expected"), [
    (("--help",), None, "Bir hedef dosyada steganografi"),
    (("scan", "--help"), None, "Analiz edilecek hedef dosya (görsel"),
    (("scan", "--help"), "en", "Target file to analyze."),
    (("--lang", "en", "doctor", "--help"), None, "Check Python, package"),
    (("plugins", "list", "--lang=en", "--help"), None, "Write the stable plugin listing"),
    (("scan", "--neutral", "--help"), "en", "Analiz edilecek hedef dosya."),
])
def test_language_help(
    tmp_path: Path, args: tuple[str, ...], language: str | None, expected: str,
) -> None:
    result = _invoke(tmp_path, *args, language=language)
    assert result.returncode == 0
    assert expected in result.stdout
    assert result.stderr == ""


def test_invalid_cli_language_is_usage_error(tmp_path: Path) -> None:
    result = _invoke(tmp_path, "scan", "missing", "--lang", "xx", language="en")
    assert result.returncode == 2
    assert "--lang" in result.stderr and "xx" in result.stderr
    assert not result.stdout


def test_legacy_scan_and_end_of_options(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DAYI_LANG", raising=False)
    assert cli.parse_cli_args(["--lang", "en", "sample.txt"]).message_mode == "en"
    assert cli.parse_cli_args(["scan", "--", "--neutral"]).message_mode == "tr"
    assert cli.parse_cli_args(["scan", "--", "--neutral"]).target == Path("--neutral")
    assert cli.parse_cli_args(["--lang=en", "scan", "--lang=tr", "sample.txt"]).message_mode == "tr"
    assert message_mode() == "tr"


def test_scan_json_and_confidence_are_identical_across_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("DAYI_LANG", raising=False)
    target = tmp_path / "sample.txt"
    target.write_text("synthetic", encoding="utf-8")

    async def fixture(_context: PluginContext) -> ToolResult:
        return ToolResult("fixture", [], 0, "", "", ["CTF{same}"], 0.0)

    registry = PluginRegistry((ToolPlugin("fixture", PluginPhase.CONCURRENT, 1, fixture),))
    monkeypatch.setattr(cli, "DayiRunner", partial(DayiRunner, registry=registry))
    monkeypatch.setattr(cli, "build_integration", lambda **_kwargs: None)
    schema = json.loads(files("dayi").joinpath("schemas/report-v3.json").read_text(encoding="utf-8"))
    reports = []
    for options in ((), ("--neutral",), ("--lang", "en"), ()):
        output = tmp_path / "report.json"
        monkeypatch.setattr(sys, "argv", [
            "dayi", "scan", str(target), *options, "--format", "json", "--output", str(output),
        ])
        with pytest.raises(SystemExit) as exc:
            cli.main()
        assert exc.value.code == 0
        assert message_mode() == "tr"
        terminal = capsys.readouterr().out
        assert "CTF{same}" in terminal and "[confirmed]" in terminal
        report = json.loads(output.read_bytes())
        Draft202012Validator(schema).validate(report)
        assert report["flag_confidence"]["CTF{same}"]["normalized_confidence"] == "confirmed"
        del report["meta"]["started_at"]
        del report["meta"]["finished_at"]
        reports.append(report)
    assert reports[1:] == reports[:-1]


def test_plugin_listing_json_does_not_change_language(tmp_path: Path) -> None:
    actual = [_invoke(tmp_path, *options, "plugins", "list", "--json")
              for options in ((), ("--neutral",), ("--lang", "en"))]
    assert all(result.returncode == 0 for result in actual)
    assert actual[0].stdout == actual[1].stdout == actual[2].stdout
    assert json.loads(actual[0].stdout)
