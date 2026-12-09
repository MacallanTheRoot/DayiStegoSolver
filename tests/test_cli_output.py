"""CLI stream and report contracts exercised in a separate process."""

import json
import os
import subprocess
import sys
from importlib.resources import files
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from dayi import cli


_SCAN_FIXTURE = """
import asyncio
import logging
import sys
from functools import partial

from dayi import cli
from dayi.reporter import ToolResult
from dayi.runner import DayiRunner
from dayi.tools._plugin import PluginPhase, PluginRegistry, ToolPlugin

async def scan(context):
    logger = logging.getLogger("dayi")
    logger.info("fixture progress")
    context.report_progress(1, 2)
    logger.warning("fixture warning")
    if context.target.name.startswith("cancel"):
        raise asyncio.CancelledError
    if context.target.name == "find-unicode.txt":
        flags = ["CTF{örnek}"]
    else:
        flags = ["CTF{sample}"] if "find" in context.target.name else []
    return ToolResult("fixture", [], 0, "", "", flags, 0.0)

# Exercise the interactive stream path even though the parent captures stdout.
sys.stdout.isatty = lambda: True
registry = PluginRegistry((ToolPlugin("fixture", PluginPhase.CONCURRENT, 1, scan),))
cli.DayiRunner = partial(DayiRunner, registry=registry)
cli.build_integration = lambda **kwargs: None
sys.argv = ["dayi", *sys.argv[1:]]
cli.main()
"""


@pytest.fixture
def run_scan(tmp_path):
    script = tmp_path / "scan_fixture.py"
    script.write_text(_SCAN_FIXTURE, encoding="utf-8")
    package_root = Path(cli.__file__).resolve().parents[1]

    def run(target, *options, stdout_encoding=None, closed_stdout=False):
        if target != "missing.txt":
            (tmp_path / target).write_text("synthetic", encoding="utf-8")
        env = {"PATH": os.defpath, "PYTHONPATH": str(package_root), "PYTHONUTF8": "1"}
        if stdout_encoding is not None:
            env["PYTHONIOENCODING"] = stdout_encoding
        output = subprocess.PIPE
        if closed_stdout:
            read_end, output = os.pipe()
            os.close(read_end)
        try:
            return subprocess.run(
                [sys.executable, str(script), "scan", target, *options],
                cwd=tmp_path, env=env, stdout=output, stderr=subprocess.PIPE,
                text=True, encoding="utf-8", timeout=20,
            )
        finally:
            if closed_stdout:
                os.close(output)

    return run


@pytest.mark.parametrize(("target", "stdout"), [("find.txt", "CTF{sample}\n"), ("empty.txt", "")])
def test_quiet_reports_flags_on_stdout_and_warnings_on_stderr(run_scan, tmp_path, target, stdout):
    result = run_scan(target, "--quiet", "--verbose", "--output", "scan")
    assert result.returncode == 0
    assert result.stdout == stdout
    assert "fixture warning" in result.stderr
    assert "fixture progress" not in result.stderr
    assert (tmp_path / "scan.txt").is_file()


@pytest.mark.parametrize("quiet", [False, True])
def test_json_stdout_is_one_report_even_with_progress_and_warning(run_scan, tmp_path, quiet):
    result = run_scan("find.txt", "--format", "json", "--output", "-", *(["--quiet"] if quiet else []))
    assert result.returncode == 0
    report = json.loads(result.stdout)
    schema = json.loads(files("dayi").joinpath("schemas/report-v3.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(report)
    assert report["all_flags_found"] == ["CTF{sample}"]
    assert "fixture warning" in result.stderr
    assert ("fixture progress" in result.stderr) is not quiet
    assert not (tmp_path / "-.json").exists()


def test_json_output_dash_path_alias_still_writes_a_file(run_scan, tmp_path):
    result = run_scan("find.txt", "--format", "json", "--output", "./-")
    assert result.returncode == 0
    assert json.loads((tmp_path / "-.json").read_text(encoding="utf-8"))["all_flags_found"] == ["CTF{sample}"]
    assert "fixture progress" in result.stdout


@pytest.mark.parametrize("mode", ["quiet", "json"])
def test_scan_streams_use_utf8_even_with_ascii_stdout(run_scan, mode):
    options = ["--quiet"] if mode == "quiet" else ["--format", "json", "--output=-"]
    result = run_scan("find-unicode.txt", *options, stdout_encoding="ascii:strict")
    assert result.returncode == 0
    if mode == "quiet":
        assert result.stdout == "CTF{örnek}\n"
    else:
        assert json.loads(result.stdout)["all_flags_found"] == ["CTF{örnek}"]


@pytest.mark.parametrize(("target", "options", "expected"), [
    ("find.txt", ["--quiet", "-o", "scan"], 1),
    ("find.txt", ["--format", "json", "--output=-"], 1),
    ("cancel.txt", ["--format", "json", "--output=-"], 130),
])
def test_stdout_failure_keeps_scan_error_and_cancellation_codes(run_scan, tmp_path, target, options, expected):
    result = run_scan(target, "--lang", "en", "--flag-exit-code", *options, closed_stdout=True)
    assert result.returncode == expected
    assert not result.stdout
    assert "Could not write to stdout" in result.stderr
    assert "Traceback" not in result.stderr
    assert "Exception ignored" not in result.stderr
    if "--quiet" in options:
        assert (tmp_path / "scan.txt").is_file()


@pytest.mark.parametrize("options", [("--quiet",), ("--format", "json", "--output", "-")])
def test_stream_mode_errors_leave_stdout_empty(run_scan, options):
    result = run_scan("missing.txt", *options)
    assert result.returncode == 1
    assert result.stdout == ""
    assert "dosya yok ortada" in result.stderr


@pytest.mark.parametrize("mode", ["default", "quiet", "json", "quiet-json"])
@pytest.mark.parametrize(("target", "ordinary", "opt_in"), [
    ("find.txt", 0, 0),
    ("empty.txt", 0, 2),
    ("missing.txt", 1, 1),
    ("cancel.txt", 130, 130),
])
def test_flag_exit_code_and_stream_modes(run_scan, mode, target, ordinary, opt_in):
    options = ["--output", "-"] if "json" in mode else ["--output", "scan"]
    if "json" in mode:
        options += ["--format", "json"]
    if "quiet" in mode:
        options.append("--quiet")

    for extra, expected in [((), ordinary), (("--flag-exit-code",), opt_in)]:
        result = run_scan(target, *options, *extra)
        assert result.returncode == expected
        flags = ["CTF{sample}"] if target == "find.txt" else []
        if "json" in mode:
            if target == "missing.txt":
                assert result.stdout == ""
            else:
                report = json.loads(result.stdout)
                assert report["all_flags_found"] == flags
                if target == "cancel.txt":
                    assert report["scan_status"] == "cancelled"
        elif mode == "quiet":
            assert result.stdout == "".join(flag + "\n" for flag in flags)


def test_flag_exit_code_does_not_mask_output_failure(run_scan, tmp_path):
    (tmp_path / "scan.txt").symlink_to("absent")
    result = run_scan("empty.txt", "--quiet", "--flag-exit-code", "--output", "scan")
    assert result.returncode == 1
    assert result.stdout == ""
    assert "sembolik bağlantı" in result.stderr
