"""Exercise T4.6 with synthetic inputs and isolated scanner doubles."""
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

import pytest
from jsonschema import Draft202012Validator

from benchmarks import generate, run
from dayi import __version__
from dayi.provenance import ProvenanceObservations
from dayi.reporter import FlagConfidence, FlagEvidence, ScanReport, ToolResult, write_json_report
from dayi.scanner import AnalysisLimit


FLAG = "FLAG{synthetic_expected}"
OTHER = "FLAG{synthetic_unexpected}"
REPORT_SCHEMA = (run.CHECKOUT / run.REPORT_SCHEMA).read_bytes()
REPORT_VALIDATORS = {1: Draft202012Validator(json.loads(REPORT_SCHEMA))}


@pytest.fixture
def corpus_dir(tmp_path: Path) -> Path:
    root = tmp_path / "corpus"
    root.mkdir()
    entries = []
    for technique in generate.TECHNIQUES:
        for label in ("positive", "negative"):
            identity = f"{technique.name}-{label}"
            filename = f"{identity}.{technique.extension}"
            positive = label == "positive"
            native = positive and technique.name in generate.NATIVE_PINS
            content = (
                generate.pinned(technique, generate.NATIVE_DIR)
                if native else identity.encode()
            )
            (root / filename).write_bytes(content)
            entries.append({
                "id": identity, "path": filename, "format": technique.format,
                "technique": technique.name, "classification": label,
                "expected_flag": technique.marker if positive else None,
                "required_tools": list(technique.tools),
                "size": len(content), "sha256": sha256(content).hexdigest(),
                "license": "MIT", "test_passphrase": generate.PASSPHRASE if native else None,
                "reproducibility_profile": "hash-pinned-native" if native else "deterministic-generated",
                "provenance": generate.provenance(technique, native),
            })
    (root / "manifest.json").write_text(json.dumps({
        "schema_version": 1, "generator_version": generate.GENERATOR_VERSION, "fixtures": entries,
    }), encoding="utf-8")
    return root


def test_valid_manifest_preflight_and_answer_file_not_selected(corpus_dir: Path) -> None:
    (corpus_dir / "solution.txt").write_text(FLAG)
    corpus = run.load_corpus(corpus_dir)
    assert len(corpus.fixtures) == 22
    assert sum(f.expected_flag is not None for f in corpus.fixtures) == 11
    assert corpus.manifest_sha256 == sha256((corpus_dir / "manifest.json").read_bytes()).hexdigest()
    assert all(f.filename != "solution.txt" for f in corpus.fixtures)


def test_corpus_reads_remain_anchored_after_root_is_renamed(
    corpus_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_read = run._read_file
    original = tmp_path / "original"
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()

    def replace_root(path, maximum, **kwargs):
        if Path(path).name == "manifest.json":
            corpus_dir.rename(original)
            corpus_dir.symlink_to(elsewhere, target_is_directory=True)
        return original_read(path, maximum, **kwargs)

    monkeypatch.setattr(run, "_read_file", replace_root)
    assert len(run.load_corpus(corpus_dir).fixtures) == 22
    assert not tuple(elsewhere.iterdir())


@pytest.mark.parametrize("damage", ["json", "duplicate-key", "duplicate-id", "traversal", "inconsistent", "flagless-positive", "checksum", "symlink", "hardlink"])
def test_invalid_corpus_preflight(corpus_dir: Path, damage: str, tmp_path: Path) -> None:
    manifest = corpus_dir / "manifest.json"
    data = json.loads(manifest.read_text())
    entries = data["fixtures"]
    file = corpus_dir / entries[0]["path"]
    if damage == "json":
        manifest.write_text("{")
    elif damage == "duplicate-key":
        manifest.write_text(manifest.read_text().replace('"schema_version": 1', '"schema_version": 1, "schema_version": 1'))
    elif damage == "checksum":
        file.write_bytes(b"changed")
    elif damage in {"symlink", "hardlink"}:
        outside = tmp_path / "outside"
        file.rename(outside)
        if damage == "symlink":
            file.symlink_to(outside)
        else:
            os.link(outside, file)
    else:
        if damage == "duplicate-id":
            entries[1]["id"] = entries[0]["id"]
        elif damage == "traversal":
            entries[0]["path"] = "../solution.txt"
        elif damage == "inconsistent":
            entries[0]["format"] = "BMP"
        else:
            entries[0]["expected_flag"] = None
        manifest.write_text(json.dumps(data))
    with pytest.raises(run.BenchmarkError):
        run.load_corpus(corpus_dir)


def _fixture(expected: str | None) -> run.Fixture:
    label = "positive" if expected else "negative"
    return run.Fixture(
        f"png-lsb-{label}", f"png-lsb-{label}.png", "png-lsb", label,
        expected, sha256(b"sample").hexdigest(), b"sample",
    )


def _report(path: Path, flags: list[str], status: str | None = "completed", *,
            full: bool = True, timeout: bool = False, error: bool = False) -> dict:
    report = ScanReport(
        "sample.png", "built-in common CTF patterns", None, "start", "finish", flags,
        [ToolResult("synthetic-scanner", [], 3, "", "", flags, 0.1, timed_out=timeout, error=error)],
        flag_pattern_source="builtin", scan_status=status, plugins_not_run=[], full_scan=full,
    )
    write_json_report(report, path)
    return json.loads(path.read_text())


def _observe(tmp_path: Path, flags: list[str], *, status: str | None = "completed",
             full: bool = True, plugin_timeout: bool = False, plugin_error: bool = False):
    path = tmp_path / "report.json"
    _report(path, flags, status, full=full, timeout=plugin_timeout, error=plugin_error)
    return run.read_report(path, tmp_path / "sample.png", _fixture(FLAG), full, REPORT_VALIDATORS)


def test_report_versions_use_their_own_contracts_without_affecting_scoring(tmp_path: Path) -> None:
    path = tmp_path / "report.json"
    report = ScanReport(
        "sample.png", "builtin", None, "start", "finish", [FLAG], [],
        flag_pattern_source="builtin", scan_status="completed", plugins_not_run=[], full_scan=True,
    )
    schema_v2 = (run.CHECKOUT / run.REPORT_SCHEMA_V2).read_bytes()
    schema_v3 = (run.CHECKOUT / run.REPORT_SCHEMA_V3).read_bytes()
    schemas = {
        **REPORT_VALIDATORS,
        2: Draft202012Validator(json.loads(schema_v2)),
        3: Draft202012Validator(json.loads(schema_v3)),
    }
    fixture = _fixture(FLAG)
    process = run.ProcessResult(0, 0.1)
    write_json_report(report, path)
    legacy = run.read_report(path, tmp_path / "sample.png", fixture, True, schemas)
    assert legacy.status == "valid"
    assert legacy.payload is not None and legacy.payload["schema_version"] == 1
    legacy_result = run.evaluate(fixture, legacy, process, True)

    report.artifact_provenance = ProvenanceObservations(incomplete_plugins=("binwalk",))
    report.provenance_limits = (("binwalk", AnalysisLimit(
        "artifact_provenance", "file_count_budget", "skipped", 4096, "files",
    )),)
    write_json_report(report, path)
    modern = run.read_report(path, tmp_path / "sample.png", fixture, True, schemas)
    assert modern.status == "valid"
    result = run.evaluate(fixture, modern, process, True)
    assert result["correctness"] == legacy_result["correctness"]
    assert result["health"] == legacy_result["health"]
    assert result["report"]["artifact_provenance"]["incomplete_plugins"] == ["binwalk"]
    assert run.read_report(path, tmp_path / "sample.png", fixture, True, REPORT_VALIDATORS).status == "unsupported_schema"

    report.flag_confidence = {FLAG: FlagConfidence("likely", (
        FlagEvidence("ocr_scanner", "ocr:target:original", "ocr", "confirmed", "likely", ("ocr-repair",)),
    ))}
    write_json_report(report, path)
    classified = run.read_report(path, tmp_path / "sample.png", fixture, True, schemas)
    assert classified.status == "valid"
    result = run.evaluate(fixture, classified, process, True)
    assert result["correctness"] == legacy_result["correctness"]
    assert result["correctness"]["tp"] == 1
    assert result["health"] == legacy_result["health"]
    assert result["report"]["flag_confidence"][FLAG]["normalized_confidence"] == "likely"


@pytest.mark.parametrize(("expected", "observed", "counts", "exact"), [
    (FLAG, [FLAG], (1, 0, 0, 0), True),
    (FLAG, [], (0, 0, 1, 0), False),
    (FLAG, [OTHER], (0, 1, 1, 0), False),
    (FLAG, [FLAG, OTHER], (1, 1, 0, 0), False),
    (FLAG, [FLAG, FLAG], (1, 0, 0, 0), True),
    (None, [], (0, 0, 0, 1), True),
    (None, [OTHER, OTHER], (0, 1, 0, 0), False),
])
def test_distinct_flag_and_control_metrics(tmp_path, expected, observed, counts, exact):
    row = run.evaluate(_fixture(expected), _observe(tmp_path, observed), run.ProcessResult(0, 0.1), True)
    assert tuple(row["correctness"][key] for key in ("tp", "fp", "fn", "tn")) == counts
    assert row["correctness"]["clean_exact_match"] is exact


@pytest.mark.parametrize(("status", "full", "process", "timed_out", "error", "healthy"), [
    ("early_stopped", False, (0, 0.1, False), False, False, True),
    ("early_stopped", True, (0, 0.1, False), False, False, False),
    ("failed", True, (1, 0.1, False), False, False, False),
    ("cancelled", True, (130, 0.1, False), False, False, False),
    (None, True, (0, 0.1, False), False, False, False),
    ("completed", True, (0, 0.1, False), True, False, False),
    ("completed", True, (0, 0.1, False), False, True, False),
    ("completed", True, (0, 0.1, True), False, False, False),
    ("completed", True, (1, 0.1, False), False, False, False),
])
def test_execution_health_is_independent(tmp_path, status, full, process, timed_out, error, healthy):
    observation = _observe(tmp_path, [], status=status, full=full, plugin_timeout=timed_out, plugin_error=error)
    result = run.ProcessResult(*process)
    row = run.evaluate(_fixture(None), observation, result, full)
    assert row["health"]["complete"] is healthy
    assert row["health"]["plugin_timeouts"] == int(timed_out)
    assert row["health"]["plugin_errors"] == int(error)
    assert row["correctness"]["tn"] == int(healthy)
    partial = run.evaluate(_fixture(FLAG), _observe(tmp_path, [FLAG], status=status, full=full,
                                                   plugin_timeout=timed_out, plugin_error=error), result, full)
    assert partial["correctness"]["tp"] == 1
    assert partial["correctness"]["positive_recovered"] is True
    assert partial["correctness"]["clean_exact_match"] is healthy


@pytest.mark.parametrize(("damage", "state"), [
    ("missing", "missing"), ("syntax", "invalid_json"), ("duplicate", "invalid_json"),
    ("nan", "invalid_json"), ("version", "unsupported_schema"), ("float-version", "unsupported_schema"),
    ("field", "invalid_structure"), ("mode", "configuration_mismatch"),
    ("target", "target_mismatch"), ("integrity", "target_mismatch"),
])
def test_report_evaluation_failures(tmp_path: Path, damage: str, state: str) -> None:
    path = tmp_path / "report.json"
    if damage in {"syntax", "duplicate", "nan"}:
        path.write_text({"syntax": "{", "duplicate": '{"a": 1, "a": 2}', "nan": '{"a": NaN}'}[damage])
    elif damage != "missing":
        report = _report(path, [FLAG])
        if damage == "version":
            report["schema_version"] = 2
        elif damage == "float-version":
            report["schema_version"] = 1.0
        elif damage == "field":
            report["all_flags_found"] = "bad"
        elif damage == "mode":
            report["full_scan"] = False
        elif damage == "target":
            report["meta"]["target_file"] = "other.png"
        else:
            report["meta"]["target_integrity"] = {
                "status": "metadata_unchanged", "scope": "pre_scan_path_observation",
                "sha256": "a" * 64, "size_bytes": 6,
            }
        path.write_text(json.dumps(report))
    observation = run.read_report(path, tmp_path / "sample.png", _fixture(FLAG), True, REPORT_VALIDATORS)
    assert observation.status == state
    row = run.evaluate(_fixture(FLAG), observation, run.ProcessResult(0, 0.1), True)
    assert row["correctness"]["unobserved_expected"] == 1
    assert not row["health"]["complete"]


@pytest.mark.parametrize("not_run", [None, [{"plugin_id": "synthetic", "reason": "interrupted_runner_failure"}]])
def test_completed_label_with_unknown_or_interrupted_plugin_data_is_not_clean(tmp_path: Path, not_run) -> None:
    path = tmp_path / "report.json"
    report = _report(path, [])
    report["plugins_not_run"] = not_run
    path.write_text(json.dumps(report))
    observation = run.read_report(path, tmp_path / "sample.png", _fixture(None), True, REPORT_VALIDATORS)
    row = run.evaluate(_fixture(None), observation, run.ProcessResult(0, 0.2), True)
    assert row["report"]["plugins_not_run"] == not_run
    assert row["correctness"]["observed_exact_match"]
    assert not row["health"]["complete"] and row["correctness"]["tn"] == 0


def test_evidence_output_handles_escaped_surrogates(tmp_path: Path) -> None:
    path = tmp_path / "report.json"
    report = _report(path, [FLAG])
    report["flag_attribution"] = {FLAG: ["\ud800"]}
    path.write_text(json.dumps(report))
    observation = run.read_report(path, tmp_path / "sample.png", _fixture(FLAG), True, REPORT_VALIDATORS)
    row = run.evaluate(_fixture(FLAG), observation, run.ProcessResult(0, 0.2), True)
    evidence = tmp_path / "observation.json"
    run._write_json(evidence, row)
    assert json.loads(evidence.read_text())["report"]["flag_attribution"] == report["flag_attribution"]


def test_runtime_and_zero_denominators() -> None:
    stats = run.runtime([5.0, None, 1.0, 3.0])
    assert stats == {"measured": 3, "missing": 1, "sum_seconds": 9.0, "median_seconds": 3.0, "p95_seconds": 5.0}
    assert run.runtime([])["p95_seconds"] is None
    empty = run.aggregate([])
    assert empty["flag_precision"] is None and empty["flag_recall"] is None
    assert empty["flag_f1"] is None and empty["clean_control_rate"] is None


def test_watchdog_drains_process_group_and_preserves_partial_report(tmp_path: Path) -> None:
    script = """
import pathlib, signal, subprocess, sys, time
signal.signal(signal.SIGINT, signal.SIG_IGN)
child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(15)'])
pathlib.Path('child.pid').write_text(str(child.pid))
signal.signal(signal.SIGINT, lambda *_: (pathlib.Path('partial').write_text('partial'), sys.exit(130)))
time.sleep(15)
"""
    try:
        outcome = run.execute_scan([sys.executable, "-c", script], tmp_path, 1)
        assert outcome.watchdog_timeout and outcome.return_code == 130 and outcome.error is None
        assert outcome.elapsed_seconds is not None and outcome.elapsed_seconds < 5
        assert (tmp_path / "partial").read_text() == "partial"
        assert _child_stopped(tmp_path)
    finally:
        _cleanup_test_child(tmp_path)


def _child_stopped(directory: Path) -> bool:
    pid = int((directory / "child.pid").read_text())
    for _ in range(100):
        try:
            state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
        except (FileNotFoundError, ProcessLookupError):
            # The entry is gone, or the process exited while it was being read.
            return True
        if state == "Z":
            return True
        time.sleep(0.01)
    return False


def test_child_that_exits_while_its_stat_is_read_counts_as_stopped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # A process that exits after /proc/<pid>/stat is opened makes the read fail
    # with ESRCH rather than ENOENT.
    (tmp_path / "child.pid").write_text("4242")
    read_text = Path.read_text

    def vanishing(path: Path, *args, **kwargs):
        if str(path) == "/proc/4242/stat":
            raise ProcessLookupError(3, "No such process")
        return read_text(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", vanishing)
    assert _child_stopped(tmp_path)
    _cleanup_test_child(tmp_path)


def _cleanup_test_child(directory: Path) -> None:
    marker = directory / "child.pid"
    if marker.is_file() and not _child_stopped(directory):
        try:
            os.kill(int(marker.read_text()), signal.SIGKILL)
        except ProcessLookupError:
            pass


def test_watchdog_allows_cli_to_finish_separate_tool_cleanup(tmp_path: Path) -> None:
    script = """
import pathlib, signal, subprocess, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(15)'], start_new_session=True)
pathlib.Path('child.pid').write_text(str(child.pid))
def stop(*_):
    child.terminate()
    time.sleep(2.1)
    child.kill()
    child.wait()
    pathlib.Path('partial').write_text('partial')
    sys.exit(130)
signal.signal(signal.SIGINT, stop)
time.sleep(15)
"""
    try:
        result = run.execute_scan([sys.executable, "-c", script], tmp_path, 1)
        assert result.watchdog_timeout and result.return_code == 130 and result.error is None
        assert (tmp_path / "partial").read_text() == "partial"
        assert _child_stopped(tmp_path)
    finally:
        _cleanup_test_child(tmp_path)


def test_watchdog_force_kills_uncooperative_scanner(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(run, "CANCEL_GRACE_SECONDS", 0.2, raising=False)
    result = run.execute_scan(
        [sys.executable, "-c", "import signal,time; signal.signal(signal.SIGINT, signal.SIG_IGN); time.sleep(30)"],
        tmp_path, 0.5,
    )
    assert result.watchdog_timeout and result.return_code == -9
    assert result.error == "cleanup_unconfirmed"
    assert result.elapsed_seconds is not None and result.elapsed_seconds < 5


@pytest.mark.parametrize("watchdog", [True, False])
def test_unconfirmed_cleanup_stops_campaign_after_saving_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, watchdog: bool,
) -> None:
    def failed_cleanup(command, directory, timeout, interrupted):
        _report(directory / "report.json", [FLAG], status="cancelled")
        return run.ProcessResult(-9, 1.0, watchdog_timeout=watchdog, error="cleanup_unconfirmed")

    monkeypatch.setattr(run, "execute_scan", failed_cleanup)
    scanner = run.Scanner(sys.executable, tmp_path, __version__, REPORT_SCHEMA)
    with pytest.raises(run.BenchmarkError, match="cleanup"):
        run.measure((_fixture(FLAG), _fixture(None)), run.Config(), scanner, tmp_path, {"external_tools": {}})
    evidence, = tmp_path.glob("repeat-*/fixture-*/observation.json")
    assert json.loads(evidence.read_text())["report"]["all_flags_found"] == [FLAG]
    assert evidence.with_name("report.json").is_file()


def test_signal_exit_before_watchdog_is_unconfirmed(tmp_path: Path) -> None:
    command = [sys.executable, "-c", "import os,signal; os.kill(os.getpid(), signal.SIGKILL)"]
    result = run.execute_scan(command, tmp_path, 3)
    assert result.return_code == -signal.SIGKILL and not result.watchdog_timeout
    assert result.error == "cleanup_unconfirmed"


@pytest.mark.parametrize("cleanup_error", [None, "cleanup_unconfirmed"])
def test_interrupt_records_cleanup_and_aborts_without_next_attempt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cleanup_error: str | None,
) -> None:
    class InterruptedProcess:
        returncode = None

        def wait(self, *, timeout: float) -> int:
            signal.raise_signal(signal.SIGINT)
            raise subprocess.TimeoutExpired("scanner", timeout)

    monkeypatch.setattr(run.subprocess, "Popen", lambda *_args, **_kwargs: InterruptedProcess())
    def cleanup(_proc):
        signal.raise_signal(signal.SIGINT)
        return cleanup_error

    monkeypatch.setattr(run, "_stop_scan", cleanup)
    scanner = run.Scanner(sys.executable, tmp_path, __version__, REPORT_SCHEMA)
    with run._capture_interrupts() as interrupted, pytest.raises(KeyboardInterrupt) as interruption:
        run.measure((_fixture(FLAG), _fixture(None)), run.Config(), scanner, tmp_path, {"external_tools": {}},
                    interrupted)
    assert interruption.value.args == (cleanup_error,)
    evidence, = tmp_path.glob("repeat-*/fixture-*/observation.json")
    process = json.loads(evidence.read_text())["process"]
    assert process["interrupted"] and process["error"] == cleanup_error


@pytest.mark.parametrize("stage", ["launch", "publication"])
def test_interrupt_keeps_late_process_evidence_and_cleanup_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], stage: str,
) -> None:
    corpus = run.Corpus(tmp_path / "corpus", "hash", "1", (_fixture(FLAG), _fixture(None)))
    monkeypatch.setattr(run, "load_corpus", lambda _root: corpus)
    monkeypatch.setattr(run, "_git", lambda *_args: b"revision")
    monkeypatch.setattr(run, "_pinned_scanner", lambda source, _revision: (
        run.Scanner(sys.executable, source, __version__, REPORT_SCHEMA), "archive-hash",
    ))
    monkeypatch.setattr(run, "_environment", lambda _scanner: {"external_tools": {}})
    events = []

    class Process:
        returncode = None

        def wait(self, *, timeout: float) -> int:
            self.returncode = -signal.SIGKILL
            return self.returncode

    def launch(*_args, **_kwargs):
        events.append("launch")
        if stage == "launch":
            signal.raise_signal(signal.SIGINT)
        return Process()

    def stop(_process):
        events.append("cleanup")
        return "cleanup_unconfirmed"

    write_json = run._write_json

    def publish(path, value):
        if path.name == "observation.json":
            events.append("publication")
            if stage == "publication":
                signal.raise_signal(signal.SIGINT)
                signal.raise_signal(signal.SIGINT)
        write_json(path, value)

    monkeypatch.setattr(run.subprocess, "Popen", launch)
    monkeypatch.setattr(run, "_stop_scan", stop)
    monkeypatch.setattr(run, "_write_json", publish)
    previous = signal.getsignal(signal.SIGINT)
    output = tmp_path / "output"
    assert run.main(["--corpus", str(corpus.root), "--output", str(output)]) == 130
    assert signal.getsignal(signal.SIGINT) is previous
    assert "Scanner cleanup could not be confirmed." in capsys.readouterr().err
    assert events == (["launch", "cleanup", "publication"] if stage == "launch" else ["launch", "publication"])
    evidence, = output.glob("repeat-*/fixture-*/observation.json")
    assert json.loads(evidence.read_text())["process"]["error"] == "cleanup_unconfirmed"
    assert not (output / "results.json").exists()


def test_actual_child_receives_only_allowlisted_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DAYI_CTFD_TOKEN", "synthetic-token")
    monkeypatch.setenv("DAYI_DISCORD_WEBHOOK_URL", "https://example.invalid/webhook")
    monkeypatch.setenv("PYTHONPATH", "/ambient/modules")
    monkeypatch.setenv("HTTPS_PROXY", "https://example.invalid/proxy")
    command = [sys.executable, "-I", "-B", "-c", "import json,os; from pathlib import Path; "
               "Path('keys.json').write_text(json.dumps(sorted(os.environ)))"]
    result = run.execute_scan(command, tmp_path, 3)
    assert result.return_code == 0
    assert set(json.loads((tmp_path / "keys.json").read_text())) == set(run.scanner_environment(tmp_path))


def test_scanner_dependency_inventory_excludes_ambient_pythonpath(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    package = "dayi-test-ambient-only"
    metadata = tmp_path / "dayi_test_ambient_only-1.0.dist-info"
    metadata.mkdir()
    (metadata / "METADATA").write_text(f"Name: {package}\nVersion: 1.0\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    monkeypatch.setattr(run, "PACKAGES", (package,))
    scanner = run.Scanner(sys.executable, tmp_path, __version__, REPORT_SCHEMA)
    assert run._environment(scanner)["python_packages"] == {package: None}


def test_process_launch_failure_has_no_measured_latency(tmp_path: Path) -> None:
    assert run.execute_scan([str(tmp_path / "no-scanner")], tmp_path, 3) == run.ProcessResult(
        None, None, error="launch_failed",
    )


def test_two_fixture_repetitions_and_no_answer_or_ambient_configuration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name in ("DAYI_DISCORD_WEBHOOK_URL", "DAYI_CTFD_TOKEN", "DAYI_CTFD_URL", "PYTHONPATH", "HTTPS_PROXY"):
        monkeypatch.setenv(name, "ambient-secret")
    assert not any("ambient-secret" in value for value in run.scanner_environment(tmp_path).values())
    pair = (_fixture(FLAG), _fixture(None))
    config = run.Config()
    source = run.Scanner(sys.executable, tmp_path / "source", __version__, REPORT_SCHEMA)
    visits = []

    def fake(command, directory, timeout, interrupted):
        assert FLAG not in str(command) and "manifest" not in str(command)
        assert "--flag" not in command and "--full-scan" in command
        assert "--wordlist" not in command and "sample.png" in command
        assert timeout == config.watchdog_seconds
        assert (directory / "sample.png").read_bytes() == b"sample"
        assert not list(directory.glob("*.json"))
        observed = [FLAG] if len(visits) % 2 == 0 else []
        visits.append(directory)
        _report(directory / "report.json", observed)
        return run.ProcessResult(0, 0.25)

    monkeypatch.setattr(run, "execute_scan", fake)
    out = run.new_output(tmp_path / "result", tmp_path / "elsewhere")
    result = run.measure(pair, config, source, out, {"external_tools": {}})
    assert len(set(visits)) == len(visits) == 6
    assert len(result["repetitions"]) == 3
    assert result["aggregate"]["tp"] == result["aggregate"]["tn"] == 3
    assert all((directory / "report.json").is_file() for directory in visits)
    assert all((directory / "observation.json").is_file() for directory in visits)
    with pytest.raises((OSError, run.BenchmarkError)):
        run.new_output(out, tmp_path / "elsewhere")


def test_report_validation_uses_pinned_schema_after_worktree_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    checkout = tmp_path / "checkout"
    worktree_schema = checkout / run.REPORT_SCHEMA
    worktree_schema.parent.mkdir(parents=True)
    worktree_schema.write_bytes(REPORT_SCHEMA)
    monkeypatch.setattr(run, "CHECKOUT", checkout)

    def fake(command, directory, timeout, interrupted):
        worktree_schema.write_text("false")
        _report(directory / "report.json", [FLAG])
        return run.ProcessResult(0, 0.1)

    monkeypatch.setattr(run, "execute_scan", fake)
    scanner = run.Scanner(sys.executable, checkout, __version__, REPORT_SCHEMA)
    result = run.measure((_fixture(FLAG),), run.Config(), scanner, tmp_path, {"external_tools": {}})
    assert result["aggregate"]["valid_reports"] == 3
    assert result["aggregate"]["tp"] == 3


def test_output_rejects_existing_dangling_and_parent_symlinks(tmp_path: Path) -> None:
    sentinel = tmp_path / "sentinel"
    sentinel.mkdir()
    (sentinel / "keep").write_bytes(b"kept")
    link = tmp_path / "alias"
    link.symlink_to(sentinel)
    dangling = tmp_path / "dangling"
    dangling.symlink_to(tmp_path / "absent")
    for path in (link, dangling, link / "new"):
        with pytest.raises((OSError, run.BenchmarkError)):
            run.new_output(path, tmp_path / "elsewhere")
    assert list(sentinel.iterdir()) == [sentinel / "keep"]
    assert (sentinel / "keep").read_bytes() == b"kept"


def test_output_path_rejects_flag_like_parent_and_name(tmp_path: Path) -> None:
    parent = tmp_path / "FLAG{synthetic_parent}"
    parent.mkdir(mode=0o700)
    for path in (parent / "result", tmp_path / "FLAG{synthetic_leaf}"):
        with pytest.raises(run.BenchmarkError, match="flag-like"):
            run.new_output(path, tmp_path / "corpus")
        assert not path.exists()


def test_output_rejects_private_parent_under_replaceable_ancestor(tmp_path: Path) -> None:
    ancestor = tmp_path / "shared"
    ancestor.mkdir()
    ancestor.chmod(0o777)
    parent = ancestor / "private"
    parent.mkdir(mode=0o700)
    output = parent / "result"
    with pytest.raises(run.BenchmarkError, match="ancestry"):
        run.new_output(output, tmp_path / "corpus")
    assert not output.exists()


@pytest.mark.parametrize("configuration", [
    {"repetitions": 2}, {"tool_seconds": float("inf")}, {"watchdog_seconds": 0},
    {"watchdog_seconds": 1, "tool_seconds": 2},
])
def test_invalid_budget(configuration):
    with pytest.raises(run.BenchmarkError):
        replace(run.Config(), **configuration)
