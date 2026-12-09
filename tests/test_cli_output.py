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


_SCAN_FIXTURE = r"""
import asyncio
import ctypes
import logging
import os
import sys
from functools import partial

from dayi import cli, reporter
from dayi.ctfshit_resolver import CtfshitResolution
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

def export_writeups(*, workspace_root, output_file):
    if sys.argv[2] == "find-native-exporter.txt":
        ctypes.CDLL(None).puts(b"fixture buffered native diagnostic")
    print("fixture exporter output", flush=True)
    output_file.write_text("# Fixture writeup\n", encoding="utf-8")
    return True, 1, {}

def resolve_writeup_exporter(**kwargs):
    print("fixture exporter import", flush=True)
    return CtfshitResolution(True, "installed", "ok", export_writeups, "fixture")

# Exercise the interactive stream path even though the parent captures stdout.
if sys.stdout is not None:
    sys.stdout.isatty = lambda: True
reporter.resolve_writeup_exporter = resolve_writeup_exporter
registry = PluginRegistry((ToolPlugin("fixture", PluginPhase.CONCURRENT, 1, scan),))
cli.DayiRunner = partial(DayiRunner, registry=registry)
cli.build_integration = lambda **kwargs: None
if sys.argv[2] == "interrupt.txt":
    async def interrupt(args):
        raise KeyboardInterrupt

    cli.async_main = interrupt
sys.argv = ["dayi", *sys.argv[1:]]
cli.main()
"""


@pytest.fixture
def run_scan(tmp_path):
    script = tmp_path / "scan_fixture.py"
    script.write_text(_SCAN_FIXTURE, encoding="utf-8")
    package_root = Path(cli.__file__).resolve().parents[1]

    def run(target, *options, stdout_encoding=None, stdout_state="open", stderr_state="open", stdout_file=None):
        if target != "missing.txt":
            (tmp_path / target).write_text("synthetic", encoding="utf-8")
        env = {"PATH": os.defpath, "PYTHONPATH": str(package_root), "PYTHONUTF8": "1"}
        if stdout_encoding is not None:
            env["PYTHONIOENCODING"] = stdout_encoding
        command = [sys.executable, str(script), "scan", target, *options]
        states = (stdout_state, stderr_state)
        closed_fds = [str(fd) for fd, state in enumerate(states, start=1) if state == "closed"]
        if closed_fds:
            command = [
                sys.executable, "-c",
                "import os, sys\nfor fd in sys.argv[1]:\n    os.close(int(fd))\nos.execv(sys.argv[2], sys.argv[2:])",
                "".join(closed_fds), *command,
            ]
        streams = []
        try:
            for state in states:
                if state == "broken-pipe":
                    read_end, write_end = os.pipe()
                    streams.append(write_end)
                    os.close(read_end)
                else:
                    streams.append(subprocess.PIPE)
            return subprocess.run(
                command,
                cwd=tmp_path, env=env, stdout=stdout_file if stdout_file is not None else streams[0], stderr=streams[1],
                text=True, encoding="utf-8", timeout=20,
            )
        finally:
            for stream in streams:
                if stream != subprocess.PIPE:
                    os.close(stream)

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


@pytest.mark.parametrize("stdout_state", ["closed", "broken-pipe"])
@pytest.mark.parametrize(("target", "options", "expected"), [
    ("find.txt", ["--quiet", "-o", "scan"], 1),
    ("find.txt", ["--format", "json", "--output=-"], 1),
    ("cancel.txt", ["--format", "json", "--output=-"], 130),
])
def test_stdout_failure_keeps_scan_error_and_cancellation_codes(
    run_scan, tmp_path, target, options, expected, stdout_state,
):
    result = run_scan(target, "--lang", "en", "--flag-exit-code", *options, stdout_state=stdout_state)
    assert result.returncode == expected
    assert not result.stdout
    assert "Could not write to stdout" in result.stderr
    assert "Traceback" not in result.stderr
    assert "Exception ignored" not in result.stderr
    if "--quiet" in options:
        assert (tmp_path / "scan.txt").is_file()


def test_named_report_still_uses_the_optional_writeup_exporter(run_scan, tmp_path):
    result = run_scan("find-native-exporter.txt", "--writeup", "case.md", "--format", "json", "-o", "scan")
    assert result.returncode == 0
    assert "fixture exporter import" in result.stdout
    assert "fixture exporter output" in result.stdout
    assert "fixture buffered native diagnostic" in result.stdout
    assert json.loads((tmp_path / "scan.json").read_text(encoding="utf-8"))["all_flags_found"] == ["CTF{sample}"]
    assert (tmp_path / "case.md").read_text(encoding="utf-8") == "# Fixture writeup\n"


@pytest.mark.parametrize("mode", ["quiet", "json"])
def test_stream_writeup_keeps_native_exporter_out_of_result_stdout(run_scan, tmp_path, mode):
    options = ["--quiet"] if mode == "quiet" else ["--format", "json", "--output=-"]
    result = run_scan(
        "find-native-exporter.txt", "--lang", "en", "--writeup", "case.md", "--ctfshit-path", "optional", *options,
    )
    assert result.returncode == 0
    assert "uses the built-in Markdown renderer" in result.stderr
    assert "fixture exporter import" not in result.stderr
    if mode == "quiet":
        assert result.stdout == "CTF{sample}\n"
    else:
        assert json.loads(result.stdout)["all_flags_found"] == ["CTF{sample}"]
    assert "CTF{sample}" in (tmp_path / "case.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("mode", ["quiet", "json"])
@pytest.mark.parametrize("writeup", [False, True])
def test_closed_stderr_does_not_send_diagnostics_to_scan_stdout(run_scan, tmp_path, mode, writeup):
    options = ["--quiet"] if mode == "quiet" else ["--format", "json", "--output=-"]
    if writeup:
        options += ["--writeup", "case.md"]
    result = run_scan("find.txt", "--log-file", "scan.log", *options, stderr_state="closed")
    assert result.returncode == 0
    assert not result.stderr
    assert "fixture warning" in (tmp_path / "scan.log").read_text(encoding="utf-8")
    if mode == "quiet":
        assert result.stdout == "CTF{sample}\n"
    else:
        assert json.loads(result.stdout)["all_flags_found"] == ["CTF{sample}"]
    if writeup:
        assert "CTF{sample}" in (tmp_path / "case.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("mode", ["quiet", "json"])
def test_broken_stderr_keeps_stdout_clean_with_a_writeup(run_scan, tmp_path, mode):
    options = ["--quiet"] if mode == "quiet" else ["--format", "json", "--output=-"]
    result = run_scan("find-native-exporter.txt", "--writeup", "case.md", *options, stderr_state="broken-pipe")
    assert result.returncode == 0
    if mode == "quiet":
        assert result.stdout == "CTF{sample}\n"
    else:
        assert json.loads(result.stdout)["all_flags_found"] == ["CTF{sample}"]
    assert "CTF{sample}" in (tmp_path / "case.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("mode", ["quiet", "json"])
@pytest.mark.parametrize("target", ["interrupt.txt", "cancel.txt"])
def test_broken_stderr_preserves_interrupt_and_cancellation_exit(run_scan, mode, target):
    options = ["--quiet"] if mode == "quiet" else ["--format", "json", "--output=-"]
    result = run_scan(target, "--flag-exit-code", *options, stderr_state="broken-pipe")
    assert result.returncode == 130
    if mode == "json" and target == "cancel.txt":
        assert json.loads(result.stdout)["scan_status"] == "cancelled"
    else:
        assert not result.stdout


@pytest.mark.parametrize(("output_name", "linked", "options"), [
    ("scan.log", False, ["--format", "json", "-o", "-", "--log-file", "scan.log"]),
    ("report.md", True, ["--format", "json", "-o", "-", "--writeup", "report"]),
    ("scan.txt", False, ["--quiet", "-o", "scan"]),
])
def test_stream_rejects_a_managed_output_alias_of_redirected_stdout(
    run_scan, tmp_path, output_name, linked, options,
):
    output = tmp_path / output_name
    output.write_bytes(b"")
    stream_path = tmp_path / "captured" if linked else output
    if linked:
        os.link(output, stream_path)
    with stream_path.open("ab") as capture:
        result = run_scan("find.txt", "--lang", "en", *options, stdout_file=capture)
    assert result.returncode == 1
    assert "stdout shares an output file" in result.stderr
    assert "fixture progress" not in result.stderr
    assert stream_path.read_bytes() == output.read_bytes() == b""


def test_json_stdout_and_distinct_managed_files_can_be_saved_together(run_scan, tmp_path):
    captured = tmp_path / "capture.json"
    with captured.open("wb") as capture:
        result = run_scan(
            "find.txt", "--format", "json", "-o", "-", "--log-file", "scan.log",
            "--writeup", "report", stdout_file=capture,
        )
    assert result.returncode == 0
    assert json.loads(captured.read_text(encoding="utf-8"))["all_flags_found"] == ["CTF{sample}"]
    assert "fixture warning" in (tmp_path / "scan.log").read_text(encoding="utf-8")
    assert "CTF{sample}" in (tmp_path / "report.md").read_text(encoding="utf-8")


def test_quiet_writeup_still_runs_after_flag_stdout_failure(run_scan, tmp_path):
    result = run_scan(
        "find.txt", "--quiet", "--lang", "en", "--writeup", "case.md", "-o", "scan",
        stdout_state="broken-pipe",
    )
    assert result.returncode == 1
    assert "Could not write to stdout" in result.stderr
    assert (tmp_path / "scan.txt").is_file()
    assert "CTF{sample}" in (tmp_path / "case.md").read_text(encoding="utf-8")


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
