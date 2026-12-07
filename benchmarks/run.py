"""Measure Dayı against the public synthetic corpus from a source checkout."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from hashlib import sha256
from importlib.metadata import version
from io import BytesIO
import json
import math
import os
from pathlib import Path
import platform
import shutil
import signal
import stat
from statistics import median
import subprocess
import sys
import tarfile
import time
from typing import Any, Callable, Iterator, Mapping, Sequence
from uuid import uuid4

from jsonschema import Draft202012Validator

from benchmarks import generate
from dayi.safe_output import write_output_bytes, write_output_text
from dayi.scanner import get_builtin_flag_pattern


CHECKOUT = Path(__file__).resolve().parents[1]
MANIFEST_SCHEMA = Path(__file__).with_name("manifest.schema.json")
REPORT_SCHEMA = Path("dayi/schemas/report-v1.json")
REPORT_SCHEMA_V2 = Path("dayi/schemas/report-v2.json")
REPORT_SCHEMA_V3 = Path("dayi/schemas/report-v3.json")
TECHNIQUES = {technique.name: technique for technique in generate.TECHNIQUES}
SCAN_PATH = "/usr/local/bin:/usr/bin:/bin"
# Dayı gives native tools 2 seconds to respond to SIGTERM before escalation.
CANCEL_GRACE_SECONDS = 5.0
REAP_GRACE_SECONDS = 1.5
CANCEL_POLL_SECONDS = 0.1
MAX_REPORT_BYTES = 16 * 1024 * 1024
SOURCE_IMPORT = (
    "import sys; from pathlib import Path; root = Path(sys.argv.pop(1)); "
    "sys.path.insert(0, str(root)); import dayi; "
    "assert Path(dayi.__file__).resolve() == root / 'dayi/__init__.py', 'Unexpected Dayi source'; "
)
SCAN_ENTRY = SOURCE_IMPORT + "from dayi.cli import main; main()"
OUTCOME_KEYS = ("tool", "elapsed_seconds", "return_code", "timed_out", "error", "skipped", "skip_reason")
PACKAGES = ("Pillow", "pytesseract", "opencv-python-headless", "opencv-python", "pyzbar", "qrcode",
            "pypdf", "oletools", "scapy", "aiohttp", "rich")
PACKAGE_PROBE = """
from importlib.metadata import PackageNotFoundError, version
import json
import sys

def installed_version(name):
    try:
        return version(name)
    except PackageNotFoundError:
        return None

print(json.dumps({name: installed_version(name) for name in sys.argv[1:]}))
"""
EXTERNAL_TOOLS = ("file", "strings", "exiftool", "binwalk", "zsteg", "steghide", "stegseek",
                  "outguess", "unzip", "tesseract", "zbarimg")
POLICY_SKIPS = {"wordlist_missing", "mini_wordlist_missing", "redundant_after_success"}
EARLY_STOP_REASONS = {"not_started_early_stop", "cancelled_early_stop", "result_discarded"}
LIMITATIONS = (
    "Labeled synthetic fixtures measure behavior on this corpus and configuration only.",
    "Final flags and attribution are scanner observations, including possible OCR-derived candidates.",
    "An empty analysis_limits list means no limit was recorded; tool labels can differ from registry IDs.",
    "Target integrity describes a pre-scan observation, not every analyzer's reads.",
    "Nearest-rank P95 is descriptive and equals the maximum with three measurements.",
    "Watchdog cleanup covers the scanner group and relies on cooperative CLI cleanup of separate worker sessions.",
)


class BenchmarkError(ValueError):
    """The benchmark could not establish its input or execution contract."""


@dataclass(frozen=True)
class Fixture:
    identity: str
    filename: str
    technique: str
    classification: str
    expected_flag: str | None
    sha256: str
    content: bytes


@dataclass(frozen=True)
class Corpus:
    root: Path
    manifest_sha256: str
    generator_version: str
    fixtures: tuple[Fixture, ...]


@dataclass(frozen=True)
class Config:
    repetitions: int = 3
    full_scan: bool = True
    tool_seconds: float = 4.0
    watchdog_seconds: float = 30.0

    def __post_init__(self) -> None:
        if not 3 <= self.repetitions <= 20:
            raise BenchmarkError("Repetitions must be between 3 and 20")
        if not 0 < self.tool_seconds <= 60 or not self.tool_seconds < self.watchdog_seconds <= 180:
            raise BenchmarkError("Require 0 < tool timeout <= 60 and tool timeout < watchdog <= 180 seconds")


@dataclass(frozen=True)
class Scanner:
    python: str
    source: Path
    package_version: str
    report_schema: bytes
    report_schema_v2: bytes | None = None
    report_schema_v3: bytes | None = None


@dataclass(frozen=True)
class ProcessResult:
    return_code: int | None
    elapsed_seconds: float | None
    watchdog_timeout: bool = False
    error: str | None = None
    interrupted: bool = False


@dataclass(frozen=True)
class Observation:
    status: str
    payload: dict[str, Any] | None = None
    report_sha256: str | None = None


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise BenchmarkError("Duplicate JSON object key")
    return result


def _finite_float(value: str) -> float:
    result = float(value)
    if not math.isfinite(result):
        raise BenchmarkError("Nonfinite JSON number")
    return result


def _strict_json(data: bytes) -> Any:
    return json.loads(
        data.decode("utf-8"), object_pairs_hook=_unique_object,
        parse_constant=_finite_float, parse_float=_finite_float,
    )


@contextmanager
def _directory(path: Path, *, trusted: bool = False) -> Iterator[tuple[Path, int]]:
    absolute = path.absolute()
    if ".." in absolute.parts:
        raise BenchmarkError("Directory paths cannot contain '..' components")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(absolute.anchor, flags)
    try:
        for part in absolute.parts[1:]:
            if trusted:
                _check_output_ancestor(fd)
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        if trusted:
            _check_output_ancestor(fd)
        yield absolute, fd
    finally:
        os.close(fd)


def _check_output_ancestor(fd: int) -> None:
    info = os.fstat(fd)
    # A sticky shared directory permits only trusted owners to replace the next trusted entry.
    if info.st_uid not in (0, os.geteuid()) or (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX):
        raise BenchmarkError("Output ancestry must be owned by root or the caller and protected from replacement")


def _read_file(path: Path | str, maximum: int, *, dir_fd: int | None = None) -> bytes:
    def identity(info: os.stat_result) -> tuple[int, ...]:
        return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    initial = os.stat(path, dir_fd=dir_fd, follow_symlinks=False)
    if not stat.S_ISREG(initial.st_mode) or initial.st_nlink != 1 or initial.st_size > maximum:
        raise BenchmarkError("Expected a bounded regular file with one link")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags, dir_fd=dir_fd), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if identity(opened) != identity(initial):
            raise BenchmarkError("File changed before reading")
        data = stream.read(maximum + 1)
        if len(data) != initial.st_size or identity(os.fstat(stream.fileno())) != identity(initial):
            raise BenchmarkError("File changed during reading")
    if identity(os.stat(path, dir_fd=dir_fd, follow_symlinks=False)) != identity(initial):
        raise BenchmarkError("File identity changed")
    return data


def load_corpus(root: Path) -> Corpus:
    with _directory(root) as (absolute, fd):
        return _load_corpus(absolute, fd)


def _load_corpus(root: Path, fd: int) -> Corpus:
    try:
        raw = _read_file("manifest.json", generate.MAX_CORPUS, dir_fd=fd)
        manifest = _strict_json(raw)
    except (OSError, ValueError, RecursionError) as exc:
        raise BenchmarkError("Cannot read the synthetic corpus manifest") from exc
    validator = Draft202012Validator(_strict_json(MANIFEST_SCHEMA.read_bytes()))
    if not validator.is_valid(manifest) or type(manifest["schema_version"]) is not int:
        raise BenchmarkError("Invalid synthetic corpus manifest v1")
    if manifest["generator_version"] != generate.GENERATOR_VERSION:
        raise BenchmarkError("Unsupported synthetic corpus generator version")

    fixtures = []
    identities: set[str] = set()
    answers: set[str] = set()
    total = len(raw)
    for entry in manifest["fixtures"]:
        technique = TECHNIQUES[entry["technique"]]
        classification = entry["classification"]
        identity = f"{technique.name}-{classification}"
        filename = f"{identity}.{technique.extension}"
        if (entry["id"], entry["path"], entry["format"]) != (identity, filename, technique.format):
            raise BenchmarkError("Inconsistent fixture identity, path or format")
        expected = entry["expected_flag"]
        if set(entry["required_tools"]) != set(technique.tools) or (
            expected is not None and not get_builtin_flag_pattern().fullmatch(expected)
        ):
            raise BenchmarkError("Inconsistent fixture tools or flag pattern")
        if identity in identities or (expected is not None and expected in answers):
            raise BenchmarkError("Duplicate fixture identity or expected marker")
        identities.add(identity)
        if expected is not None:
            answers.add(expected)
        try:
            content = _read_file(filename, generate.MAX_FILE, dir_fd=fd)
        except (OSError, BenchmarkError) as exc:
            raise BenchmarkError(f"Invalid corpus fixture {identity}") from exc
        digest = sha256(content).hexdigest()
        if digest != entry["sha256"] or len(content) != entry["size"]:
            raise BenchmarkError(f"Checksum or size mismatch for {identity}")
        pin = generate.NATIVE_PINS.get(technique.name)
        if classification == "positive" and pin and (digest, len(content)) != (pin.sha256, pin.size):
            raise BenchmarkError(f"Native pin does not match {identity}")
        total += len(content)
        fixtures.append(Fixture(identity, filename, technique.name, classification, expected, digest, content))
    if len(identities) != 2 * len(TECHNIQUES) or total > generate.MAX_CORPUS:
        raise BenchmarkError("Corpus pair inventory or total byte budget does not match v1")
    return Corpus(root, sha256(raw).hexdigest(), manifest["generator_version"], tuple(fixtures))


def new_output(path: Path, corpus_root: Path) -> Path:
    if path.name in {"", ".", ".."}:
        raise BenchmarkError("Expected a fresh output directory name")
    with _directory(path.absolute().parent, trusted=True) as (parent, fd):
        output = parent / path.name
        # Some native tools include the absolute input directory in their output.
        if get_builtin_flag_pattern().search(str(output)):
            raise BenchmarkError("Output path must not contain flag-like text")
        if parent.is_relative_to(corpus_root.absolute()) or any(
            (directory / ".git").exists() for directory in (parent, *parent.parents)
        ):
            raise BenchmarkError("Output must be outside the corpus and Git checkouts")
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise BenchmarkError("Output parent must be owned by the caller and not writable by group or others")
        os.mkdir(path.name, mode=0o700, dir_fd=fd)
        return output


def scanner_environment(directory: Path) -> dict[str, str]:
    # Allowlist from scratch. There are no inherited integration, loader or proxy settings.
    return {
        "PATH": SCAN_PATH, "HOME": str(directory), "TMPDIR": str(directory),
        "XDG_CONFIG_HOME": str(directory), "XDG_CACHE_HOME": str(directory),
        "XDG_DATA_HOME": str(directory), "LC_ALL": "C.UTF-8", "TZ": "UTC",
    }


def _signal_group(process: subprocess.Popen[bytes], sig: int) -> None:
    try:
        os.killpg(process.pid, sig)
    except ProcessLookupError:
        pass


def _stop_scan(process: subprocess.Popen[bytes]) -> str | None:
    # Let the CLI cancel its own worker sessions and publish any partial report.
    # Observe the leader without reaping it so the process group ID stays reserved.
    if process.returncode is not None:
        return None if process.returncode in (0, 130) else "cleanup_unconfirmed"
    deadline = time.monotonic() + CANCEL_GRACE_SECONDS
    owned = True
    cooperative = False
    try:
        _signal_group(process, signal.SIGINT)
        while (remaining := deadline - time.monotonic()) > 0:
            if os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
                cooperative = True
                break
            time.sleep(min(0.025, remaining))
    except ChildProcessError:
        owned = False
        return "cleanup_unconfirmed"
    finally:
        if owned:
            _signal_group(process, signal.SIGKILL)
    try:
        process.wait(timeout=REAP_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        return "cleanup_deadline"
    if not cooperative or process.returncode not in (0, 130):
        return "cleanup_unconfirmed"
    return None


@contextmanager
def _capture_interrupts() -> Iterator[Callable[[], bool]]:
    interrupted = False

    def handle_interrupt(_signal: int, _frame: object) -> None:
        nonlocal interrupted
        interrupted = True

    previous = signal.signal(signal.SIGINT, handle_interrupt)
    try:
        yield lambda: interrupted
    finally:
        signal.signal(signal.SIGINT, previous)


def execute_scan(
    command: Sequence[str], directory: Path, watchdog: float, interrupted: Callable[[], bool] = lambda: False,
) -> ProcessResult:
    if interrupted():
        return ProcessResult(None, None, interrupted=True)
    started = time.monotonic()
    try:
        process = subprocess.Popen(
            command, cwd=directory, env=scanner_environment(directory),
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError:
        return ProcessResult(None, None, error="launch_failed")

    deadline = started + watchdog
    timed_out = False
    while not interrupted():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            timed_out = True
            break
        try:
            process.wait(timeout=min(CANCEL_POLL_SECONDS, remaining))
        except subprocess.TimeoutExpired:
            continue
        break
    if process.returncode is None:
        error = _stop_scan(process)
    elif process.returncode < 0 or (interrupted() and process.returncode not in (0, 130)):
        error = "cleanup_unconfirmed"
    else:
        error = None
    return ProcessResult(process.returncode, time.monotonic() - started, timed_out, error, interrupted())


def read_report(
    path: Path, target: Path, fixture: Fixture, full_scan: bool, schemas: Mapping[int, Draft202012Validator],
) -> Observation:
    try:
        raw = _read_file(path, MAX_REPORT_BYTES)
    except FileNotFoundError:
        return Observation("missing")
    except (BenchmarkError, OSError):
        return Observation("unreadable")
    digest = sha256(raw).hexdigest()
    try:
        report = _strict_json(raw)
    except (ValueError, RecursionError):
        return Observation("invalid_json", report_sha256=digest)
    if not isinstance(report, dict):
        return Observation("invalid_structure", report_sha256=digest)
    version = report.get("schema_version")
    if type(version) is not int or version not in schemas:
        return Observation("unsupported_schema", report_sha256=digest)
    if not schemas[version].is_valid(report):
        return Observation("invalid_structure", report_sha256=digest)
    meta = report["meta"]
    if report["full_scan"] is not full_scan or meta["flag_pattern_source"] != "builtin" or meta["wordlist"] is not None:
        return Observation("configuration_mismatch", report, digest)
    if Path(meta["target_file"]) not in {target, Path(target.name)}:
        return Observation("target_mismatch", report, digest)
    integrity = meta.get("target_integrity")
    if integrity and (
        integrity["status"] == "changed"
        or (integrity["status"] == "metadata_unchanged"
            and (integrity["sha256"], integrity["size_bytes"]) != (fixture.sha256, len(fixture.content)))
    ):
        return Observation("target_mismatch", report, digest)
    return Observation("valid", report, digest)


def evaluate(
    fixture: Fixture, observation: Observation, process: ProcessResult, full_scan: bool,
    capability_unavailable: str | None = None,
) -> dict[str, Any]:
    report = observation.payload
    tools = [{key: tool[key] for key in OUTCOME_KEYS} for tool in report["tool_results"]] if report else None
    plugin_errors = sum(tool["error"] for tool in tools) if tools is not None else None
    plugin_timeouts = sum(tool["timed_out"] for tool in tools) if tools is not None else None
    limits = report["analysis_limits"] if report else None
    solver_limits = [
        item for item in limits if report["schema_version"] == 1 or item["source"] != "artifact_provenance"
    ] if limits is not None and report is not None else None
    status = report["scan_status"] if report else None
    not_run = report["plugins_not_run"] if report else None
    allowed_skips = POLICY_SKIPS | EARLY_STOP_REASONS if status == "early_stopped" and not full_scan else POLICY_SKIPS
    lifecycle_consistent = not_run is not None and all(item["reason"] in allowed_skips for item in not_run)
    process_failed = process.return_code not in (None, 0) and not process.watchdog_timeout
    valid = observation.status == "valid"
    complete = (
        valid and process.return_code == 0 and not process.watchdog_timeout and not process.interrupted
        and process.error is None
        and (status == "completed" or (status == "early_stopped" and not full_scan))
        and lifecycle_consistent
        and not plugin_errors and not plugin_timeouts and not solver_limits and capability_unavailable is None
    )
    expected = {fixture.expected_flag} if fixture.expected_flag is not None else set()
    observed = set(report["all_flags_found"]) if valid and report is not None else set()
    tp, fp, fn = len(expected & observed), len(observed - expected), len(expected - observed)
    exact = valid and observed == expected
    return {
        "fixture_id": fixture.identity, "technique": fixture.technique, "classification": fixture.classification,
        "input_sha256": fixture.sha256, "process": asdict(process),
        "report_status": observation.status, "report_sha256": observation.report_sha256,
        "report": {
            "schema_version": report["schema_version"], "full_scan": report["full_scan"],
            "scan_status": status, "all_flags_found": report["all_flags_found"],
            "flag_attribution": report["flag_attribution"], "tool_results": tools,
            "plugins_not_run": not_run, "analysis_limits": limits,
            "target_integrity": report["meta"].get("target_integrity"),
            "tool_versions": report["meta"].get("tool_versions"),
            **({"artifact_provenance": report["artifact_provenance"]} if "artifact_provenance" in report else {}),
            **({"flag_confidence": report["flag_confidence"]} if "flag_confidence" in report else {}),
        } if report is not None else None,
        "correctness": {
            "tp": tp, "fp": fp, "fn": fn, "tn": int(not expected and not observed and complete),
            "unobserved_expected": len(expected) if not valid else 0,
            "positive_recovered": bool(expected) and not fn,
            "observed_exact_match": exact, "clean_exact_match": exact and complete,
        },
        "health": {
            "complete": complete, "process_failed": process_failed, "plugin_errors": plugin_errors,
            "plugin_timeouts": plugin_timeouts,
            "has_recorded_limits": bool(solver_limits) if solver_limits is not None else None,
            "capability_unavailable": capability_unavailable,
        },
    }


def _rate(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def runtime(values: Sequence[float | None]) -> dict[str, int | float | None]:
    ordered = sorted(value for value in values if value is not None)
    count = len(ordered)
    return {
        "measured": count, "missing": len(values) - count, "sum_seconds": sum(ordered),
        "median_seconds": median(ordered) if count else None,
        "p95_seconds": ordered[(95 * count + 99) // 100 - 1] if count else None,
    }


def aggregate(rows: Sequence[dict[str, Any]]) -> dict[str, Any]:
    scores = [row["correctness"] for row in rows]
    tp, fp, fn, tn = (sum(score[key] for score in scores) for key in ("tp", "fp", "fn", "tn"))
    positives = sum(row["classification"] == "positive" for row in rows)
    negatives = len(rows) - positives
    timeouts = sum(row["process"]["watchdog_timeout"] for row in rows)
    plugin_coverage = [row["health"] for row in rows if row["report"] and row["report"]["tool_results"]]
    positive_recovered = sum(score["positive_recovered"] for score in scores)
    exact = sum(score["clean_exact_match"] for score in scores)
    false_positive_controls = sum(
        row["classification"] == "negative" and row["correctness"]["fp"] > 0 for row in rows
    )
    return {
        "attempts": len(rows), "positive_attempts": positives, "negative_attempts": negatives,
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "unobserved_expected": sum(score["unobserved_expected"] for score in scores),
        "positive_recovered": positive_recovered, "positive_recovery_rate": _rate(positive_recovered, positives),
        "clean_exact_matches": exact, "clean_exact_match_rate": _rate(exact, len(rows)),
        "flag_precision": _rate(tp, tp + fp), "flag_recall": _rate(tp, tp + fn),
        "flag_f1": _rate(2 * tp, 2 * tp + fp + fn),
        "clean_control_rate": _rate(tn, negatives),
        "false_positive_controls": false_positive_controls,
        "false_positive_control_rate": _rate(false_positive_controls, negatives),
        "incomplete_attempts": sum(not row["health"]["complete"] for row in rows),
        "capability_unavailable_attempts": sum(row["health"]["capability_unavailable"] is not None for row in rows),
        "valid_reports": sum(row["report_status"] == "valid" for row in rows),
        "missing_reports": sum(row["report_status"] == "missing" for row in rows),
        "report_failures": sum(row["report_status"] != "valid" for row in rows),
        "process_failures": sum(row["health"]["process_failed"] for row in rows),
        "launch_failures": sum(row["process"]["error"] == "launch_failed" for row in rows),
        "watchdog_timeouts": timeouts, "watchdog_timeout_rate": _rate(timeouts, len(rows)),
        "plugin_observed_attempts": len(plugin_coverage),
        "plugin_timeouts": sum(item["plugin_timeouts"] for item in plugin_coverage),
        "plugin_errors": sum(item["plugin_errors"] for item in plugin_coverage),
        "attempts_with_plugin_timeout": sum(bool(item["plugin_timeouts"]) for item in plugin_coverage),
        "plugin_timeout_attempt_rate": _rate(sum(bool(item["plugin_timeouts"]) for item in plugin_coverage),
                                              len(plugin_coverage)),
        "attempts_with_recorded_limits": sum(bool(row["health"]["has_recorded_limits"]) for row in rows),
        "runtime": runtime([row["process"]["elapsed_seconds"] for row in rows]),
    }


def _write_json(path: Path, value: object) -> None:
    write_output_text(path, json.dumps(value, indent=2, ensure_ascii=True, allow_nan=False) + "\n")


def _capability(
    fixture: Fixture, observation: Observation, environment: dict[str, Any],
) -> str | None:
    if fixture.technique.startswith("steghide-") and environment["external_tools"].get("steghide") is False:
        return "steghide_missing_on_scan_path"
    if fixture.technique == "qr-png" and observation.payload and any(
        item["tool"] == "qr_scanner" and item["skipped"]
        and item["skip_reason"] == "no optional QR backend is available"
        for item in observation.payload["tool_results"]
    ):
        return "scanner_reported_no_qr_backend"
    return None


def _attempt(
    fixture: Fixture, config: Config, scanner: Scanner, directory: Path, environment: dict[str, Any],
    schemas: Mapping[int, Draft202012Validator], interrupted: Callable[[], bool],
) -> dict[str, Any]:
    directory.mkdir(mode=0o700)
    workspace = directory / "workspace"
    workspace.mkdir(mode=0o700)
    target = directory / ("sample" + Path(fixture.filename).suffix)
    report_path = directory / "report.json"
    write_output_bytes(target, lambda stream: stream.write(fixture.content))
    command = [
        scanner.python, "-I", "-B", "-c", SCAN_ENTRY, str(scanner.source),
        "scan", target.name, "--format", "json", "--output", report_path.name,
        "--workspace-dir", workspace.name, "--timeout", str(config.tool_seconds),
        "--threads", "1", "--bf-limit", "1000",
    ]
    if config.full_scan:
        command.append("--full-scan")
    process = execute_scan(command, directory, config.watchdog_seconds, interrupted)
    observation = read_report(report_path, target, fixture, config.full_scan, schemas)
    try:
        unchanged = _read_file(target, generate.MAX_FILE) == fixture.content
    except (OSError, BenchmarkError):
        unchanged = False
    if not unchanged:
        observation = Observation("input_changed", observation.payload, observation.report_sha256)
    row = evaluate(fixture, observation, process, config.full_scan, _capability(fixture, observation, environment))
    _write_json(directory / "observation.json", row)
    return row


def measure(
    fixtures: Sequence[Fixture], config: Config, scanner: Scanner, output: Path, environment: dict[str, Any],
    interrupted: Callable[[], bool] = lambda: False,
) -> dict[str, Any]:
    schemas = {1: Draft202012Validator(_strict_json(scanner.report_schema))}
    if scanner.report_schema_v2 is not None:
        schemas[2] = Draft202012Validator(_strict_json(scanner.report_schema_v2))
    if scanner.report_schema_v3 is not None:
        schemas[3] = Draft202012Validator(_strict_json(scanner.report_schema_v3))
    rows = []
    repetitions = []
    start = time.monotonic()
    for index in range(1, config.repetitions + 1):
        repetition_start = time.monotonic()
        directory = output / f"repeat-{index:02d}"
        directory.mkdir(mode=0o700)
        attempts = []
        for number, fixture in enumerate(fixtures, 1):
            if interrupted():
                raise KeyboardInterrupt
            attempt_path = directory / f"fixture-{number:02d}"
            row = _attempt(fixture, config, scanner, attempt_path, environment, schemas, interrupted)
            cleanup_error = row["process"]["error"]
            cleanup_uncertain = cleanup_error in {"cleanup_deadline", "cleanup_unconfirmed"}
            if interrupted() or row["process"]["interrupted"]:
                raise KeyboardInterrupt(cleanup_error if cleanup_uncertain else None)
            if cleanup_uncertain:
                raise BenchmarkError("Scanner cleanup could not be confirmed; attempt evidence retained")
            row["evidence_directory"] = attempt_path.relative_to(output).as_posix()
            attempts.append(row)
        repetitions.append({"number": index, "elapsed_seconds": time.monotonic() - repetition_start,
                            "aggregate": aggregate(attempts), "attempts": attempts})
        rows.extend(attempts)
    return {
        "elapsed_seconds": time.monotonic() - start,
        "repetition_runtime": runtime([item["elapsed_seconds"] for item in repetitions]),
        "repetitions": repetitions, "aggregate": aggregate(rows),
        "by_technique": {
            name: aggregate([row for row in rows if row["technique"] == name])
            for name in dict.fromkeys(fixture.technique for fixture in fixtures)
        },
        "by_fixture": {
            fixture.identity: aggregate([row for row in rows if row["fixture_id"] == fixture.identity])
            for fixture in fixtures
        },
    }


def _git(*args: str) -> bytes:
    return subprocess.run(
        ["git", "-C", str(CHECKOUT), *args], check=True, timeout=10,
        env={"PATH": SCAN_PATH, "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull},
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    ).stdout


def _pinned_scanner(source: Path, revision: str) -> tuple[Scanner, str]:
    archive = _git("archive", "--format=tar", revision, "dayi")
    with tarfile.open(fileobj=BytesIO(archive), mode="r:") as tree:
        for entry in tree:
            relative = Path(entry.name)
            if not relative.is_relative_to("dayi") or ".." in relative.parts:
                raise BenchmarkError("Unexpected path in scanner source tree")
            destination = source / relative
            if entry.isdir():
                destination.mkdir(mode=0o700)
            elif entry.isfile():
                stream = tree.extractfile(entry)
                if stream is None:
                    raise BenchmarkError("Cannot read pinned scanner source")
                with stream:
                    contents = stream.read()
                write_output_bytes(destination, lambda file: file.write(contents))
            else:
                raise BenchmarkError("Unexpected file type in scanner source tree")
    report_schema = (source / REPORT_SCHEMA).read_bytes()
    if report_schema != (CHECKOUT / REPORT_SCHEMA).read_bytes():
        raise BenchmarkError("Worktree report schema differs from the pinned scanner")
    additional_schemas: list[bytes | None] = []
    for schema_version, path in ((2, REPORT_SCHEMA_V2), (3, REPORT_SCHEMA_V3)):
        schema = (source / path).read_bytes() if (source / path).is_file() else None
        if schema is not None and schema != (CHECKOUT / path).read_bytes():
            raise BenchmarkError(f"Worktree report v{schema_version} schema differs from the pinned scanner")
        additional_schemas.append(schema)
    python = str(Path(sys.executable).absolute())
    package = subprocess.run(
        [python, "-I", "-B", "-c", SOURCE_IMPORT + "print(dayi.__version__)", str(source)],
        cwd=source, env=scanner_environment(source), check=True, timeout=10,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    ).stdout.decode("ascii").strip()
    return Scanner(python, source, package, report_schema, *additional_schemas), sha256(archive).hexdigest()


def _environment(scanner: Scanner) -> dict[str, Any]:
    probe = subprocess.run(
        [scanner.python, "-I", "-B", "-c", PACKAGE_PROBE, *PACKAGES], cwd=scanner.source,
        env=scanner_environment(scanner.source), check=True, timeout=10,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )
    return {
        "python_version": platform.python_version(), "python_implementation": platform.python_implementation(),
        "system": platform.system(), "kernel_release": platform.release(), "machine": platform.machine(),
        "logical_cpus": os.cpu_count(), "cpu_affinity": sorted(os.sched_getaffinity(0)),
        "load_average_at_start": os.getloadavg(), "python_packages": _strict_json(probe.stdout),
        "evaluator_jsonschema_version": version("jsonschema"),
        "external_tools": {tool: shutil.which(tool, path=SCAN_PATH) is not None for tool in EXTERNAL_TOOLS},
    }


def _summary(metadata: dict[str, Any], data: dict[str, Any]) -> str:
    totals = data["aggregate"]
    stats = totals["runtime"]

    def seconds(value: float | None) -> str:
        return f"{value:.3f}" if value is not None else "n/a"

    lines = [
        f"Dayı synthetic benchmark {metadata['run_id']}",
        f"Revision {metadata['revision']} | {metadata['package_version']}",
        f"Attempts {totals['attempts']} | valid reports {totals['valid_reports']} | incomplete {totals['incomplete_attempts']}",
        f"Positive recovered {totals['positive_recovered']}/{totals['positive_attempts']} | "
        f"clean negatives {totals['tn']}/{totals['negative_attempts']} | clean exact {totals['clean_exact_matches']}",
        f"TP {totals['tp']} | FP {totals['fp']} | FN {totals['fn']} | TN {totals['tn']}",
        f"Watchdog timeouts {totals['watchdog_timeouts']} | plugin timeouts {totals['plugin_timeouts']} | "
        f"plugin errors {totals['plugin_errors']} | missing reports {totals['missing_reports']}",
        f"Benchmark wall {data['elapsed_seconds']:.3f}s | measured scan sum {stats['sum_seconds']:.3f}s",
        f"Per-attempt median {seconds(stats['median_seconds'])}s | P95 {seconds(stats['p95_seconds'])}s",
        "Technique                 TP   FP   FN   TN  Incomplete  Watchdog",
    ]
    for name, counts in data["by_technique"].items():
        lines.append(f"{name:<24} {counts['tp']:>3}  {counts['fp']:>3}  {counts['fn']:>3}  "
                     f"{counts['tn']:>3}  {counts['incomplete_attempts']:>10}  {counts['watchdog_timeouts']:>8}")
    lines.append("See results.json for measurements, timing distributions and coverage denominators.")
    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="New private result directory")
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--mode", choices=("full", "default"), default="full")
    parser.add_argument("--tool-timeout", type=float, default=4.0)
    parser.add_argument("--watchdog", type=float, default=30.0)
    args = parser.parse_args(argv)
    with _capture_interrupts() as interrupted:
        return _run_benchmark(args, interrupted)


def _run_benchmark(args: argparse.Namespace, interrupted: Callable[[], bool]) -> int:
    try:
        if sys.platform != "linux" or not hasattr(os, "waitid") or not hasattr(os, "WNOWAIT"):
            raise BenchmarkError("The benchmark needs Linux process-group and waitid support")
        config = Config(args.repetitions, args.mode == "full", args.tool_timeout, args.watchdog)
        corpus = load_corpus(args.corpus)
        revision = _git("rev-parse", "--verify", "HEAD^{commit}").decode("ascii").strip()
        output = new_output(args.output, corpus.root)
        source = output / "scanner-source"
        source.mkdir(mode=0o700)
        scanner, scan_digest = _pinned_scanner(source, revision)
        metadata = {
            "run_id": uuid4().hex, "started_at": datetime.now(timezone.utc).isoformat(),
            "revision": revision, "scanner_archive_sha256": scan_digest,
            "runner_sha256": sha256(Path(__file__).read_bytes()).hexdigest(),
            "report_schema_sha256": sha256(scanner.report_schema).hexdigest(),
            "package_version": scanner.package_version, "corpus_manifest_sha256": corpus.manifest_sha256,
            "generator_version": corpus.generator_version, "environment": _environment(scanner),
            "config": {**asdict(config), "threads": 1, "bf_limit": 1000, "flag_pattern": "builtin",
                       "wordlist": None, "notifications": False, "warmup_runs": 0,
                       "watchdog_cleanup_grace_seconds": CANCEL_GRACE_SECONDS,
                       "watchdog_reap_grace_seconds": REAP_GRACE_SECONDS, "execution_path": SCAN_PATH},
        }
        if scanner.report_schema_v2 is not None:
            metadata["report_schema_v2_sha256"] = sha256(scanner.report_schema_v2).hexdigest()
        if scanner.report_schema_v3 is not None:
            metadata["report_schema_v3_sha256"] = sha256(scanner.report_schema_v3).hexdigest()
        _write_json(output / "run.json", metadata)
        data = measure(corpus.fixtures, config, scanner, output, metadata["environment"], interrupted)
        if interrupted():
            raise KeyboardInterrupt
        fixtures = [
            {"id": fixture.identity, "technique": fixture.technique, "classification": fixture.classification,
             "sha256": fixture.sha256, "size": len(fixture.content), "expected_flag": fixture.expected_flag}
            for fixture in corpus.fixtures
        ]
        summary = _summary(metadata, data)
        write_output_text(output / "summary.txt", summary)
        _write_json(output / "results.json", {
            "benchmark_schema_version": 1, "run": metadata, "fixtures": fixtures, "limitations": LIMITATIONS,
            **data,
        })
        print(summary, end="")
        aggregate_results = data["aggregate"]
        return int(any(aggregate_results[key] for key in (
            "report_failures", "process_failures", "watchdog_timeouts", "launch_failures",
        )))
    except KeyboardInterrupt as exc:
        detail = " Scanner cleanup could not be confirmed." if exc.args and exc.args[0] else ""
        print(f"Benchmark interrupted; evidence already written is retained.{detail}", file=sys.stderr)
        return 130
    except (OSError, BenchmarkError, subprocess.SubprocessError, tarfile.TarError) as exc:
        print(f"Benchmark failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
