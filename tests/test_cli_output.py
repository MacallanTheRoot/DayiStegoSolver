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

    def run(target, *options):
        if target != "missing.txt":
            (tmp_path / target).write_text("synthetic", encoding="utf-8")
        env = {"PATH": os.defpath, "PYTHONPATH": str(package_root), "PYTHONUTF8": "1"}
        return subprocess.run(
            [sys.executable, str(script), "scan", target, *options],
            cwd=tmp_path, env=env, capture_output=True, text=True, encoding="utf-8", timeout=20,
        )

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


@pytest.mark.parametrize("options", [("--quiet",), ("--format", "json", "--output", "-")])
def test_stream_mode_errors_leave_stdout_empty(run_scan, options):
    result = run_scan("missing.txt", *options)
    assert result.returncode == 1
    assert result.stdout == ""
    assert "dosya yok ortada" in result.stderr
