"""
dayi/cli.py
~~~~~~~~~~~~
Entry point for the Dayı Stego Solver CLI — v3.0.

New in v3.0:
  --writeup  : Generate an automatic Markdown writeup after the scan.
               Integrates with the optional ctfshit exporter if available;
               falls back to a built-in Markdown generator otherwise.

New in v2.0:
  --webhook     : Discord incoming webhook URL for real-time flag notifications.
  --ctfd-url    : CTFd platform URL for automatic flag submission.
  --ctfd-token  : CTFd API token (Token <value>).
  --challenge-id: CTFd challenge ID to submit found flags against.
  --challenge-name: Human-readable challenge name (appears in Discord embed).

Integration is opt-in: if none of the above are provided, the tool behaves
exactly as v1.x. When configured, each found flag is dispatched immediately
(fire-and-forget) without waiting for the scan to finish.

ARGPARSE FLEXIBILITY: The explicit ``scan`` command and a small legacy argv
    normalizer share one scan parser and one execution path.

GRACEFUL SHUTDOWN: KeyboardInterrupt → asyncio task cancelled → integration
    drained → partial report written → exit 130 (SIGINT convention).
"""
import argparse
import asyncio
import errno
import io
import logging
import os
import stat
import sys
from contextlib import suppress
from pathlib import Path
from typing import TextIO

from dayi import __version__
from dayi.doctor import doctor_exit_code, render_json, render_plain, run_diagnostics
from dayi.messages import MessageMode, message, use_message_mode
from dayi.plugin_inspector import (
    inspect_plugins,
    render_json as render_plugins_json,
    render_plain as render_plugins_plain,
)
from dayi.persona import PlainTerminalUI, setup_logger
from dayi.scanner import build_flag_pattern_config
from dayi.runner import (
    DayiRunner,
    WorkspaceConfigurationError,
    validate_workspace_parent,
)
from dayi.redaction import redact_report
from dayi.reporter import (
    JsonReportSerializationError, ScanReport, export_markdown_writeup, report_output_path,
    serialize_json_report, write_report,
)
from dayi.safe_output import UnsafeOutputPathError
from dayi.integrations import build_integration
from dayi.wordlists import resolve_wordlist
from dayi.tools.ocr_scanner import validate_ocr_language


def _positive_float(value: str) -> float:
    """Parse a strictly positive floating-point CLI value."""
    parsed = float(value)
    if parsed <= 0:
        raise argparse.ArgumentTypeError(message("cli.validation.positive"))
    return parsed


def _positive_int(value: str) -> int:
    """Parse a strictly positive integer CLI value."""
    parsed = int(value)
    if parsed <= 0:
        raise argparse.ArgumentTypeError(message("cli.validation.positive"))
    return parsed


def _nonnegative_int(value: str) -> int:
    """Parse a non-negative integer CLI value."""
    parsed = int(value)
    if parsed < 0:
        raise argparse.ArgumentTypeError(message("cli.validation.nonnegative"))
    return parsed


def _ocr_language(value: str) -> str:
    """Validate a language expression without accepting Tesseract options."""
    try:
        return validate_ocr_language(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _add_display_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--lang", choices=("tr", "en"), default=argparse.SUPPRESS, help=message("cli.help.lang"),
    )
    parser.add_argument(
        "--neutral", action="store_true", default=argparse.SUPPRESS, help=message("cli.help.neutral"),
    )


def _select_message_mode(lang: str | None, neutral: bool) -> MessageMode:
    if lang == "en":
        return "en"
    if neutral:
        return "neutral"
    if lang is None and os.environ.get("DAYI_LANG", "").strip().lower() == "en":
        return "en"
    return "tr"


class _ReportOutputPath(argparse.Action):
    """Keep the exact dash token distinct from ordinary file paths."""

    def __call__(self, parser, namespace, values, option_string=None):
        namespace.output_dash = values == "-"
        setattr(namespace, self.dest, Path(values))


def _build_scan_parent_parser() -> argparse.ArgumentParser:
    """
    Build and return the CLI argument parser.

    Returns:
        Configured ArgumentParser instance.
    """
    parser = argparse.ArgumentParser(
        add_help=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    # ── Core arguments ────────────────────────────────────────────────────────
    parser.add_argument(
        "target",
        metavar=message("cli.metavar.target"),
        type=Path,
        help=message("cli.help.target"),
    )
    parser.add_argument(
        "--flag", "-f",
        metavar="REGEX",
        default=None,
        help=message("cli.help.flag"),
    )
    parser.add_argument(
        "--wordlist", "-w",
        metavar="WORDLIST",
        type=Path,
        default=None,
        help=message("cli.help.wordlist"),
    )
    parser.add_argument(
        "--require-wordlist",
        action="store_true",
        help=message("cli.help.require_wordlist"),
    )
    parser.add_argument(
        "--output", "-o",
        metavar=message("cli.metavar.output"),
        action=_ReportOutputPath,
        default=Path("dayi_rapor"),
        help=message("cli.help.output"),
    )
    parser.add_argument(
        "--workspace-dir",
        metavar="PATH",
        type=Path,
        default=None,
        help=message("cli.help.workspace"),
    )
    parser.add_argument(
        "--format",
        choices=["txt", "json", "html"],
        default="txt",
        help=message("cli.help.format"),
    )
    parser.add_argument(
        "--redact",
        action="store_true",
        help=message("cli.help.redact"),
    )
    parser.add_argument(
        "--timeout", "-t",
        metavar=message("cli.metavar.timeout"),
        type=_positive_float,
        default=60.0,
        help=message("cli.help.timeout"),
    )
    parser.add_argument(
        "--threads",
        metavar="N",
        type=_positive_int,
        default=8,
        help=message("cli.help.threads"),
    )
    parser.add_argument(
        "--bf-limit",
        metavar="N",
        type=_nonnegative_int,
        default=1000,
        help=message("cli.help.brute_force_limit"),
    )
    parser.add_argument(
        "--log-file",
        metavar="LOG",
        type=str,
        default=None,
        help=message("cli.help.log_file"),
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help=message("cli.help.verbose"),
    )
    parser.add_argument("--quiet", action="store_true", help=message("cli.help.quiet"))
    parser.add_argument("--flag-exit-code", action="store_true", help=message("cli.help.flag_exit_code"))
    parser.add_argument(
        "--ocr-lang",
        metavar="LANG",
        type=_ocr_language,
        default="eng",
        help=message("cli.help.ocr_language"),
    )
    parser.add_argument(
        "--ocr-exhaustive",
        action="store_true",
        help=message("cli.help.ocr_exhaustive"),
    )
    parser.add_argument(
        "--full-scan",
        action="store_true",
        help=message("cli.help.full_scan"),
    )

    # ── v2.0 Integration arguments ────────────────────────────────────────────
    integration_group = parser.add_argument_group(
        message("cli.help.integration_title"),
        message("cli.help.integration_description"),
    )
    integration_group.add_argument(
        "--webhook",
        metavar="URL",
        type=str,
        default=None,
        help=message("cli.help.webhook"),
    )
    integration_group.add_argument(
        "--ctfd-url",
        metavar="URL",
        type=str,
        default=None,
        help=message("cli.help.ctfd_url"),
    )
    integration_group.add_argument(
        "--ctfd-allow-http",
        action="store_true",
        default=False,
        help=message("cli.help.ctfd_allow_http"),
    )
    integration_group.add_argument(
        "--ctfd-token",
        metavar="TOKEN",
        type=str,
        default=None,
        help=message("cli.help.ctfd_token"),
    )
    integration_group.add_argument(
        "--challenge-id",
        metavar="ID",
        type=int,
        default=None,
        help=message("cli.help.challenge_id"),
    )
    integration_group.add_argument(
        "--challenge-name",
        metavar="NAME",
        type=str,
        default=None,
        help=message("cli.help.challenge_name"),
    )

    # ── v3.0 Writeup argument ─────────────────────────────────────────────────
    writeup_group = parser.add_argument_group(
        message("cli.help.writeup_title"),
        message("cli.help.writeup_description"),
    )
    writeup_group.add_argument(
        "--writeup",
        metavar="WRITEUP.md",
        type=Path,
        default=None,
        help=message("cli.help.writeup"),
    )
    writeup_group.add_argument(
        "--ctfshit-path",
        metavar="PATH",
        type=Path,
        default=None,
        help=message("cli.help.ctfshit_path"),
    )

    return parser


def build_arg_parser() -> argparse.ArgumentParser:
    """Build the top-level parser and its explicit scan command."""
    parser = argparse.ArgumentParser(
        prog="dayi",
        description=message("cli.help.description", version=__version__),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    _add_display_options(parser)
    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")
    scan_parser = subparsers.add_parser(
        "scan",
        parents=[_build_scan_parent_parser()],
        help=message("cli.help.scan"),
        description=message("cli.help.scan_description"),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=message("cli.help.scan_examples"),
    )
    scan_parser.set_defaults(command="scan")
    _add_display_options(scan_parser)
    doctor_parser = subparsers.add_parser(
        "doctor",
        help=message("cli.help.doctor"),
        description=message("cli.help.doctor_description"),
    )
    doctor_parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help=message("cli.help.doctor_json"),
    )
    doctor_parser.add_argument(
        "--ctfshit-path",
        metavar="PATH",
        type=Path,
        default=None,
        help=message("cli.help.doctor_ctfshit_path"),
    )
    doctor_parser.set_defaults(command="doctor")
    _add_display_options(doctor_parser)
    plugins_parser = subparsers.add_parser(
        "plugins",
        help=message("cli.help.plugins"),
        description=message("cli.help.plugins_description"),
    )
    plugin_actions = plugins_parser.add_subparsers(
        dest="plugins_action",
        metavar="ACTION",
        required=True,
    )
    _add_display_options(plugins_parser)
    plugins_list_parser = plugin_actions.add_parser(
        "list",
        help=message("cli.help.plugins_list"),
    )
    plugins_list_parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help=message("cli.help.plugins_json"),
    )
    plugins_list_parser.set_defaults(command="plugins", plugins_action="list")
    _add_display_options(plugins_list_parser)
    from dayi.ai_pilot import add_arguments as add_ai_arguments

    ai_parser = subparsers.add_parser("ai", help=message("cli.help.ai"))
    add_ai_arguments(ai_parser)
    _add_display_options(ai_parser)
    return parser


def normalize_cli_argv(argv: list[str]) -> list[str]:
    """Map the legacy flat scan syntax onto the explicit scan command."""
    tokens = list(argv)
    if not tokens:
        return ["scan"]
    # Leading display options can precede a command or belong to a legacy scan.
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token == "--neutral" or token.startswith("--lang="):
            index += 1
        elif token == "--lang" and index + 1 < len(tokens) and not tokens[index + 1].startswith("-"):
            index += 2
        else:
            break
    if index < len(tokens) and tokens[index] in {"-h", "--help", "--version", "scan", "doctor", "plugins", "ai"}:
        return tokens
    return ["scan", *tokens]


def parse_cli_args(
    argv: list[str] | None = None,
    parser: argparse.ArgumentParser | None = None,
) -> argparse.Namespace:
    """Parse explicit or legacy scan arguments into one shared namespace."""
    raw_args = list(sys.argv[1:] if argv is None else argv)
    tokens = normalize_cli_argv(raw_args)
    # Help can exit during parsing. Resolve the presentation before constructing
    # the parser, and let the full parser validate options and report errors.
    display_parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False, exit_on_error=False)
    display_parser.add_argument("--lang")
    display_parser.add_argument("--neutral", action="store_true")
    try:
        display, _ = display_parser.parse_known_args(tokens)
    except argparse.ArgumentError:
        mode = _select_message_mode(None, False)
    else:
        mode = _select_message_mode(display.lang, display.neutral)
    with use_message_mode(mode):
        active_parser = parser if parser is not None else build_arg_parser()
        args = active_parser.parse_args(tokens)
        if getattr(args, "redact", False) and (args.format == "html" or args.writeup is not None):
            active_parser.error(message("cli.error.redact_unsupported"))
    args.message_mode = _select_message_mode(getattr(args, "lang", None), getattr(args, "neutral", False))
    return args


def _configured_secrets(args: argparse.Namespace) -> tuple[str, ...]:
    """CTFd token and Discord webhook values from the CLI and the environment."""
    values = (
        args.ctfd_token, args.webhook,
        os.environ.get("DAYI_CTFD_TOKEN"), os.environ.get("DAYI_DISCORD_WEBHOOK_URL"),
    )
    return tuple(value for value in values if value)


def _json_to_stdout(args: argparse.Namespace) -> bool:
    return args.format == "json" and getattr(args, "output_dash", False)


def _select_ctfshit_path(cli_path: Path | None) -> tuple[Path | None, str | None]:
    """Select one authoritative explicit ctfshit checkout path."""
    if cli_path is not None:
        return cli_path, "cli"

    environment_value = os.environ.get("DAYI_CTFSHIT_PATH")
    if environment_value is None or not environment_value.strip():
        return None, None
    return Path(environment_value.strip()), "environment"


async def _run_analysis(args: argparse.Namespace, logger) -> tuple[ScanReport | None, int]:
    """
    Core async analysis logic, separated for clean Ctrl+C handling.

    Constructs the optional FlagIntegration from CLI args and wires it into
    DayiRunner so notifications are dispatched as flags are found.

    Args:
        args:   Parsed CLI arguments for the shared scan execution path.
        logger: Configured logger instance.

    Returns:
        Tuple of (ScanReport or None on fatal error, exit_code).
    """
    target: Path = args.target.resolve()

    # ── Input validation ──────────────────────────────────────────────────────
    if not target.exists():
        logger.error(message("cli.scan.input_missing", target=target))
        return None, 1

    if not target.is_file():
        logger.error(message("cli.scan.input_not_file", target=target))
        return None, 1

    wordlist_resolution = resolve_wordlist(args.wordlist)
    wordlist = wordlist_resolution.resolved
    if wordlist_resolution.requested is not None:
        logger.info(message("cli.scan.wordlist_requested", path=wordlist_resolution.requested))
        resolved_label = wordlist or message("cli.scan.wordlist_missing")
        logger.info(message("cli.scan.wordlist_resolved", path=resolved_label))
    if wordlist_resolution.requested is not None and wordlist is None:
        logger.warning(message("cli.scan.wordlist_unavailable"))
    if args.require_wordlist and wordlist is None:
        requested_label = str(args.wordlist) if args.wordlist is not None else message("cli.scan.wordlist_missing")
        logger.error(message("cli.scan.wordlist_required", requested_label=requested_label))
        return None, 1

    pattern_config = build_flag_pattern_config(args.flag)
    if pattern_config is None:
        logger.error(message("cli.scan.invalid_pattern"))
        return None, 1

    workspace_parent: Path | None = None
    if args.workspace_dir is not None:
        try:
            workspace_parent = validate_workspace_parent(args.workspace_dir)
        except WorkspaceConfigurationError as exc:
            logger.error(message("cli.scan.workspace_error", error=exc))
            return None, 1

    # ── Integration setup ─────────────────────────────────────────────────────
    integration = build_integration(
        webhook_url=args.webhook,
        ctfd_url=args.ctfd_url,
        ctfd_token=args.ctfd_token,
        challenge_id=args.challenge_id,
        challenge_name=args.challenge_name,
        ctfd_allow_http=args.ctfd_allow_http,
    )

    # ── Summary log ───────────────────────────────────────────────────────────
    logger.info(message("cli.scan.target", target=target))
    logger.info(message("cli.scan.flag_pattern", pattern=pattern_config.display))
    logger.info(message("cli.scan.pattern_source", source=pattern_config.source))
    logger.info(message("cli.scan.wordlist", path=wordlist or message("cli.scan.not_specified")))
    logger.info(message("cli.scan.timeout", seconds=args.timeout))
    logger.info(message("cli.scan.threads", threads=args.threads))
    limit = args.bf_limit or message("cli.scan.brute_force_unlimited")
    logger.info(message("cli.scan.brute_force_limit", limit=limit))
    workspace_label = workspace_parent or message("cli.scan.system_temp")
    logger.info(message("cli.scan.workspace_parent", path=workspace_label))
    if args.full_scan:
        logger.info(message("cli.scan.full_scan"))
    if integration:
        channels = getattr(integration, "configured_channels", ())
        if not isinstance(channels, tuple):
            channels = ()
        active = message("cli.scan.active")
        disabled = message("cli.scan.disabled")
        logger.info(message("cli.scan.ctfd_status", status=active if "ctfd" in channels else disabled))
        logger.info(message("cli.scan.webhook_status", status=active if "discord" in channels else disabled))
        challenge = message("cli.scan.configured" if "ctfd" in channels else "cli.scan.not_specified")
        logger.info(message("cli.scan.challenge_id_status", status=challenge))
    logger.info("")

    runner = DayiRunner(
        target=target,
        pattern=pattern_config.compiled,
        wordlist=wordlist,
        timeout=args.timeout,
        bf_threads=args.threads,
        bf_limit=args.bf_limit,
        integration=integration,
        workspace_parent=workspace_parent,
        pattern_display=pattern_config.display,
        pattern_source=pattern_config.source,
        include_possible_artifacts=args.verbose,
        ocr_language=args.ocr_lang,
        ocr_exhaustive=args.ocr_exhaustive,
        full_scan=args.full_scan,
        ui=PlainTerminalUI(logger) if args.quiet or _json_to_stdout(args) else None,
    )

    logger.info(message("cli.scan.starting"))

    # Wrap run_all in a Task for clean Ctrl+C cancellation
    task = asyncio.create_task(runner.run_all())
    try:
        report = await task
        return report, 0
    except asyncio.CancelledError:
        # run_all() caught CancelledError, drained integration, and built a
        # partial report — retrieve it via _build_report() as final fallback.
        report = runner._last_report or runner._build_report()
        return report, 130


def _describe_output_error(exc: OSError, path: object) -> str:
    """Short Turkish reason plus the path the user asked for (no secrets)."""
    if isinstance(exc, UnsafeOutputPathError):
        reason = message(f"cli.output.reason.{exc.reason}", fallback=exc.reason)
    else:
        reason = exc.strerror or type(exc).__name__
    filename = exc.filename if exc.filename is not None else path
    return message("cli.output.error_details", reason=reason, filename=filename)


def _write_scan_stdout(text: str, logger: logging.Logger) -> bool:
    """Write a UTF-8 scan result regardless of the selected terminal encoding."""
    try:
        output = sys.stdout
        if output is None:
            raise OSError(errno.EBADF, os.strerror(errno.EBADF))
        buffer = getattr(output, "buffer", None)
        if buffer is None:
            print(text, file=output, flush=True)
        else:
            if isinstance(buffer, io.BufferedWriter):
                # A broken pipe must not leave pending bytes for interpreter shutdown.
                buffer.flush()
                buffer = buffer.raw
            remaining = memoryview((text + "\n").encode("utf-8"))
            while remaining:
                written = buffer.write(remaining)
                if not written:
                    raise OSError("stdout did not accept the scan output")
                remaining = remaining[written:]
            buffer.flush()
    except (OSError, ValueError) as exc:
        reason = exc.strerror if isinstance(exc, OSError) else None
        logger.error(message("cli.output.stdout_error", reason=reason or type(exc).__name__))
        return False
    return True


def _finish_diagnostics(stream: TextIO | None, notice: str | None = None) -> None:
    """Finish CLI diagnostics without changing the command's status on failure."""
    if stream is None:
        return
    try:
        if notice is not None:
            stream.write(notice + "\n")
        stream.flush()
    except (OSError, ValueError):
        # A second failed flush at interpreter shutdown would replace the exit status.
        with suppress(OSError, ValueError):
            stream.close()


def _redirected_stdout_alias(
    args: argparse.Namespace, json_stdout: bool, writeup_path: Path | None,
) -> Path | None:
    if sys.stdout is None:
        return None
    try:
        stdout_info = os.fstat(sys.stdout.fileno())
    except (AttributeError, OSError, ValueError):
        return None
    if not stat.S_ISREG(stdout_info.st_mode):
        return None

    outputs: list[Path] = []
    if not json_stdout:
        outputs.append(report_output_path(args.output, args.format))
    if args.log_file:
        outputs.append(Path(args.log_file))
    if writeup_path is not None:
        outputs.append(writeup_path)
    for path in outputs:
        try:
            if os.path.samestat(stdout_info, path.stat()):
                return path
        except OSError:
            continue
    return None


async def async_main(args: argparse.Namespace) -> int:
    """Run a scan in the presentation mode chosen by the parser."""
    with use_message_mode(getattr(args, "message_mode", "tr")):
        return await _run_scan_command(args)


async def _run_scan_command(args: argparse.Namespace) -> int:
    """
    Async entry point: configures logger, dispatches analysis, writes report.

    Args:
        args: Parsed CLI arguments.

    Returns:
        Exit code.
    """
    json_stdout = _json_to_stdout(args)
    stream_mode = args.quiet or json_stdout
    writeup_path: Path | None = args.writeup
    if writeup_path is not None and writeup_path.suffix.lower() != ".md":
        writeup_path = writeup_path.with_suffix(".md")
    if stream_mode:
        alias = _redirected_stdout_alias(args, json_stdout, writeup_path)
        if alias is not None:
            _finish_diagnostics(sys.stderr, message("cli.output.stdout_alias", path=alias))
            return 1
    try:
        logger = setup_logger(
            name="dayi",
            log_file=args.log_file,
            verbose=args.verbose,
            console_stream=sys.stderr if stream_mode else sys.stdout,
            console_enabled=not stream_mode or sys.stderr is not None,
            quiet=args.quiet,
        )
    except OSError as exc:
        _finish_diagnostics(
            sys.stderr, message("cli.output.log_error", details=_describe_output_error(exc, args.log_file)),
        )
        return 1

    logger.info(message("persona.banner.start", version=__version__))
    logger.info(message("cli.scan.ready"))

    report, exit_code = await _run_analysis(args, logger)

    if report is not None:
        output_path: Path = args.output
        # A masked copy: ``report`` keeps the real values for other outputs.
        written = redact_report(report, _configured_secrets(args)) if args.redact else report
        try:
            if json_stdout:
                if not _write_scan_stdout(serialize_json_report(written), logger):
                    exit_code = exit_code or 1
            elif args.format == "html":
                write_report(written, output_path, fmt=args.format, protected_source=Path(report.target_file))
            else:
                write_report(written, output_path, fmt=args.format)
        except JsonReportSerializationError:
            logger.error(message("cli.output.invalid_json"))
            return exit_code or 1
        except OSError as exc:
            logger.error(
                message("cli.output.report_error", details=_describe_output_error(exc, output_path))
            )
            return exit_code or 1
        if not json_stdout:
            logger.info(message("cli.output.report_ready", path=report_output_path(output_path, args.format)))
            if args.quiet and report.all_flags:
                if not _write_scan_stdout("\n".join(report.all_flags), logger):
                    exit_code = exit_code or 1

        # ── v3.0 Writeup generation ───────────────────────────────────────────
        if writeup_path is not None:
            ctfshit_path, ctfshit_source = _select_ctfshit_path(args.ctfshit_path)
            if not stream_mode:
                if ctfshit_source == "cli":
                    logger.debug("[*] Açık ctfshit yolu seçildi.")
                elif ctfshit_source == "environment":
                    logger.debug("[*] DAYI_CTFSHIT_PATH seçildi.")
            logger.info(message("cli.output.writeup_started"))
            try:
                if stream_mode:
                    if ctfshit_source is not None:
                        logger.warning(message("cli.output.writeup_builtin_stream"))
                    export_markdown_writeup(report, writeup_path, builtin_only=True)
                else:
                    export_markdown_writeup(report, writeup_path, ctfshit_path=ctfshit_path)
            except OSError as exc:
                logger.error(
                    message("cli.output.writeup_error", details=_describe_output_error(exc, writeup_path))
                )
                return exit_code or 1

    if exit_code == 0 and args.flag_exit_code and report is not None and not report.all_flags:
        return 2
    return exit_code


def main() -> None:
    """
    Synchronous CLI entry point.

    Normalizes the legacy flat syntax into the explicit scan command before
    parsing so both forms use the same analysis implementation.
    """
    args = parse_cli_args()
    with use_message_mode(args.message_mode):
        sys.exit(_dispatch(args))


def _dispatch(args: argparse.Namespace) -> int:
    if args.command == "ai":
        from dayi.ai_pilot import run_command

        return run_command(args)

    if args.command == "doctor":
        ctfshit_path, ctfshit_source = _select_ctfshit_path(args.ctfshit_path)
        report = run_diagnostics(
            ctfshit_path=ctfshit_path,
            ctfshit_path_source=ctfshit_source,
        )
        rendered = render_json(report) if args.json_output else render_plain(report)
        print(rendered)
        return doctor_exit_code(report)

    if args.command == "plugins":
        try:
            report = inspect_plugins()
        except Exception as exc:
            print(
                message("cli.plugins.inspection_failed", error=exc),
                file=sys.stderr,
            )
            return 1
        rendered = (
            render_plugins_json(report)
            if args.json_output
            else render_plugins_plain(report)
        )
        print(rendered)
        return 0

    stream_mode = args.quiet or _json_to_stdout(args)
    try:
        exit_code = asyncio.run(async_main(args))
    except KeyboardInterrupt:
        _finish_diagnostics(sys.stderr if stream_mode else sys.stdout, message("cli.scan.interrupted"))
        return 130

    if stream_mode:
        _finish_diagnostics(sys.stderr)
    return exit_code


if __name__ == "__main__":
    main()
