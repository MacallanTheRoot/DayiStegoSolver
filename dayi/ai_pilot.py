"""Execute a bounded sequence of local analyses chosen by a model."""

from __future__ import annotations

import argparse
import asyncio
from dataclasses import replace
from datetime import datetime, timezone
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from uuid import uuid4

from dayi.ai_provider import STOP, Provider, ProviderError, select_provider
from dayi.ai_writeup import (
    check_trace_writeup_paths, load_pilot_trace, load_style_sample, write_ai_pilot_writeups,
)
from dayi.forensics import TargetIntegrity, file_identity
from dayi.provenance import ProvenanceObservations
from dayi.reporter import ScanReport, ToolResult, collect_flag_confidence, serialize_json_report
from dayi.safe_output import open_regular_file, write_output_text
from dayi.scanner import build_flag_pattern_config
from dayi.text_stego import escape_unsafe_text
from dayi.tools import strings, text_stego_scanner
from dayi.tools._plugin import PluginContext, PluginRegistry

DEFAULT_TIMEOUT = 30.0
MAX_TIMEOUT = 60.0
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_PREVIEW = 800

# Keep the callable registry closed over the two read-only built-ins.
_REGISTRY = PluginRegistry((*strings.PLUGIN_SPECS, *text_stego_scanner.PLUGIN_SPECS))
_CHOICES = {
    "strings": "List printable byte sequences and match common CTF flag patterns.",
    "text_stego_scanner": "Decode and check bounded text, including encoded and nested text.",
}


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("target", nargs="?", type=Path, help="Target file for live AI pilot analysis")
    parser.add_argument("--question", help="CTF question (up to 2,000 characters)")
    parser.add_argument("--hint", help="Optional clue (up to 1,000 characters)")
    parser.add_argument("--provider", choices=("auto", "openai", "test"), default=argparse.SUPPRESS,
                        help="Auto uses OpenAI with an API key, otherwise the offline test provider. "
                             "OpenAI receives the question, hint, file size and bounded tool observations.")
    parser.add_argument("--model", help="OpenAI model override")
    parser.add_argument("--timeout", type=float, default=argparse.SUPPRESS,
                        help="Total time for live model decisions and local attempts in seconds (1–60, default 30)")
    parser.add_argument("--output", default=argparse.SUPPRESS,
                        help="Live trace JSON path with adjacent step reports, or - for stdout (default)")
    parser.add_argument("--trace", type=Path,
                        help="Existing AI pilot trace JSON to render as bilingual writeups")
    parser.add_argument("--writeup-dir", type=Path,
                        help="Directory to write writeup.tr.md and writeup.en.md")
    parser.add_argument("--style-sample", type=Path,
                        help="Optional Markdown/text sample to adapt heading order, person, and detail")


def _snapshot(target: Path, directory: Path) -> tuple[Path, TargetIntegrity]:
    with open_regular_file(target) as stream:
        initial = file_identity(os.fstat(stream.fileno()))
        if initial[2] > MAX_FILE_BYTES:
            raise ValueError("AI pilot input exceeds 8 MiB")
        data = stream.read(initial[2] + 1)
        if len(data) != initial[2] or file_identity(os.fstat(stream.fileno())) != initial:
            raise ValueError("AI pilot input changed while it was read")
    staged = directory / "input"
    staged.write_bytes(data)
    return staged, TargetIntegrity("metadata_unchanged", sha256(data).hexdigest(), len(data))


def _flags(results: list[ToolResult]) -> list[str]:
    flags = {}
    for result in results:
        flags.update(dict.fromkeys(result.flags_found))
        for extracted in result.extracted_flags.values():
            flags.update(dict.fromkeys(extracted))
    return list(flags)


def _report(target: str, integrity: TargetIntegrity, results: list[ToolResult],
            started_at: str, finished_at: str, status: str) -> dict:
    config = build_flag_pattern_config(None)
    flags = _flags(results)
    report = ScanReport(
        target_file=target,
        target_integrity=integrity,
        flag_pattern=config.display,
        flag_pattern_source=config.source,
        wordlist=None,
        started_at=started_at,
        finished_at=finished_at,
        all_flags=flags,
        tool_results=results,
        all_artifacts=list(dict.fromkeys(artifact for result in results for artifact in result.artifacts_found)),
        scan_status=status,
        flag_confidence=collect_flag_confidence(results, flags),
        artifact_provenance=ProvenanceObservations(),
    )
    return json.loads(serialize_json_report(report))


def _observation(result: ToolResult, staged: Path, status: str, index: int) -> dict:
    return {
        "status": status,
        "tool_result_index": index,
        "return_code": result.return_code,
        "elapsed_seconds": round(result.elapsed_seconds, 3),
        "stdout": escape_unsafe_text(result.stdout.replace(str(staged), "[input]"), limit=MAX_PREVIEW),
        "stderr": escape_unsafe_text(result.stderr.replace(str(staged), "[input]"), limit=MAX_PREVIEW),
    }


def _status(result: ToolResult) -> str:
    if result.timed_out:
        return "timed_out"
    if result.skipped:
        return "skipped"
    if result.error or result.return_code not in (None, 0):
        return "error"
    return "flag_candidate" if _flags([result]) else "no_match"


def _timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


async def run_pilot(
    target: Path, question: str, hint: str | None, provider: Provider, timeout: float,
) -> dict:
    """Run distinct allowlisted analyses against one local snapshot."""
    if not question.strip() or len(question) > 2000:
        raise ValueError("Provide a question of 1–2,000 characters")
    if hint is not None and len(hint) > 1000:
        raise ValueError("The hint may contain up to 1,000 characters")
    if not math.isfinite(timeout) or not 1 <= timeout <= MAX_TIMEOUT:
        raise ValueError("AI pilot timeout must be between 1 and 60 seconds")

    with TemporaryDirectory(prefix="dayi-ai-") as folder:
        workspace = Path(folder)
        staged, integrity = _snapshot(target, workspace)
        return await _analyse(staged, target.name, integrity, question, hint, provider, timeout)


async def _analyse(
    staged: Path, target: str, integrity: TargetIntegrity, question: str, hint: str | None,
    provider: Provider, timeout: float,
) -> dict:
    loop = asyncio.get_running_loop()
    started = loop.time()
    deadline = started + timeout
    started_at = _timestamp()
    plugins = {plugin.plugin_id: plugin for plugin in _REGISTRY.plugins}
    choices = {key: description for key, description in _CHOICES.items() if key in plugins}
    results: list[ToolResult] = []
    steps = []
    reason = "exhausted"
    error = None
    input_info = {"target_file": target, "sha256": integrity.sha256, "size_bytes": integrity.size_bytes}
    pattern = build_flag_pattern_config(None).compiled

    while choices and loop.time() < deadline:
        context = {
            "question": question,
            "hint": hint,
            "file_size": integrity.size_bytes,
            "observations": [
                {"tool_id": step["tool_id"], **step["observed_result"]} for step in steps
            ],
        }
        try:
            remaining = deadline - loop.time()
            selection = await asyncio.wait_for(provider.choose(dict(choices), context, remaining), remaining)
        except asyncio.TimeoutError:
            reason = "timeout"
            break
        except ProviderError as exc:
            reason, error = "provider_error", str(exc)
            break

        if selection == STOP:
            reason = "model_stopped"
            break
        if not isinstance(selection, str) or selection not in choices:
            reason = "invalid_selection"
            break
        del choices[selection]
        remaining = deadline - loop.time()
        if remaining <= 0:
            reason = "timeout"
            break

        plugin = plugins[selection]
        plugin_context = PluginContext(
            target=staged, flag_pattern=pattern, timeout=remaining, wordlist=None,
            mini_wordlist=(), bf_threads=1, bf_limit=0, workspace=staged.parent,
        )
        step_started_at = _timestamp()
        step_started = loop.time()
        try:
            result = await asyncio.wait_for(plugin.run(plugin_context), remaining)
        except asyncio.TimeoutError:
            result = ToolResult(selection, [], None, "", "Pilot deadline reached", [], loop.time() - step_started,
                                timed_out=True)
        except Exception:
            result = ToolResult(selection, [], None, "", "Local analysis failed", [], loop.time() - step_started,
                                error=True)
        result = replace(result, command=[target if item == str(staged) else item for item in result.command])
        status = _status(result)
        finished_at = _timestamp()
        local_report = _report(target, integrity, [result], step_started_at, finished_at,
                               "failed" if status in {"error", "timed_out"} else "completed")
        steps.append({
            "tool_id": selection,
            "tool": result.tool_name,
            "input": input_info,
            "observed_result": _observation(result, staged, status, len(results)),
            "produced_files": [],
            "flag_attribution": local_report["flag_attribution"],
            "report": local_report,
        })
        results.append(result)
        if status == "flag_candidate":
            reason = "flag_candidate"
            break

    if reason == "exhausted" and loop.time() >= deadline:
        reason = "timeout"
    if reason in {"timeout", "provider_error", "invalid_selection"}:
        report_status = "failed"
    else:
        report_status = "early_stopped" if reason == "flag_candidate" else "completed"
    return {
        "schema_version": 1,
        "provider": {"name": provider.name, "model": provider.model},
        "question": question,
        "hint": hint,
        "limits": {"attempts": len(_CHOICES), "timeout_seconds": timeout},
        "elapsed_seconds": round(loop.time() - started, 3),
        "stop_reason": reason,
        "error": error,
        "steps": steps,
        "report": _report(target, integrity, results, started_at, _timestamp(), report_status),
    }


def _publish(trace: dict, output: str, source: Path) -> None:
    path = None if output == "-" else Path(output)
    run_id = uuid4().hex[:12]
    for index, step in enumerate(trace["steps"], 1):
        report = step.pop("report")
        if path is not None:
            artifact = path.with_name(f"{path.stem}.{run_id}.step-{index:02d}.json")
            write_output_text(artifact, json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                              protected_source=source)
            step["produced_files"].append(artifact.name)
    serialized = json.dumps(trace, ensure_ascii=False, indent=2, allow_nan=False)
    if path is None:
        print(serialized)
    else:
        write_output_text(path, serialized + "\n", protected_source=source)


def run_command(args: argparse.Namespace) -> int:
    try:
        if args.style_sample is not None and args.writeup_dir is None:
            raise ValueError("--style-sample requires --writeup-dir")
        if args.trace is not None:
            live_options = [
                f"--{name}" for name in ("provider", "output", "timeout") if hasattr(args, name)
            ]
            if live_options:
                raise ValueError(
                    f"--trace cannot be combined with {', '.join(live_options)}. "
                    "These options apply to live analysis."
                )
            if (
                args.target is not None
                or args.question is not None
                or args.hint is not None
                or args.model is not None
            ):
                raise ValueError("--trace cannot be combined with target, --question, --hint, or --model")
            if args.writeup_dir is None:
                raise ValueError("--trace requires --writeup-dir")
            trace = load_pilot_trace(args.trace)
            sample_text = load_style_sample(args.style_sample) if args.style_sample is not None else None
            tr_path, en_path = write_ai_pilot_writeups(
                trace,
                args.writeup_dir,
                style_sample=sample_text,
                protected_source=args.trace,
            )
            print(tr_path)
            print(en_path)
            return 0

        if args.target is None:
            raise ValueError("Provide a target file or --trace")
        if args.question is None:
            raise ValueError("--question is required when analyzing a target file")
        output = getattr(args, "output", "-")
        if output != "-" and args.writeup_dir is not None:
            check_trace_writeup_paths(Path(output), args.writeup_dir)
        sample_text = load_style_sample(args.style_sample) if args.style_sample is not None else None
        provider = select_provider(getattr(args, "provider", "auto"), args.model)
        timeout = getattr(args, "timeout", DEFAULT_TIMEOUT)
        trace = asyncio.run(run_pilot(args.target, args.question, args.hint, provider, timeout))
        _publish(trace, output, args.target)
        if args.writeup_dir is not None:
            write_ai_pilot_writeups(
                trace,
                args.writeup_dir,
                style_sample=sample_text,
                protected_source=args.target,
            )
    except (OSError, ValueError) as exc:
        print(f"AI pilot: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return int(trace["stop_reason"] in {"timeout", "provider_error", "invalid_selection"})
