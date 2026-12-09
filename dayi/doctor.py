"""Dependency-free installation diagnostics for Dayı Stego Solver."""
from __future__ import annotations

import importlib
import importlib.metadata
import importlib.util
import json
import os
import platform
import re
import selectors
import signal
import shutil
import site
import stat
import subprocess
import sys
import threading
import time
import unicodedata
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Sequence

from dayi import MAX_SUPPORTED_PYTHON, MIN_SUPPORTED_PYTHON, __version__
from dayi.cancellation import check_cancelled
from dayi.ctfshit_resolver import inspect_writeup_exporter
from dayi.forensics import FileIdentity, ToolVersion, file_identity
from dayi.integrations import inspect_native_notification_configuration
from dayi.messages import message as ui_message, use_message_mode
from dayi.tools._base import external_tool_environment

DOCTOR_SCHEMA_VERSION = 1
VERSION_PROBE_TIMEOUT_SECONDS = 3.0
VERSION_PROBE_STREAM_BYTES = 8 * 1024
VERSION_TEXT_CHARS = 240
_ANSI_ESCAPE_PATTERN = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|[@-_])")


@dataclass(frozen=True)
class ExternalToolDefinition:
    """Static allowlisted executable diagnostic definition."""

    tool_id: str
    command: str
    version_args: tuple[str, ...]
    category: str
    capability: str


@dataclass(frozen=True)
class PythonCapabilityDefinition:
    """Static optional Python capability definition."""

    capability_id: str
    import_name: str
    distribution: str
    display_name: str
    capability: str
    distribution_alternatives: tuple[str, ...] = ()


@dataclass(frozen=True)
class CoreDiagnostic:
    """Core runtime and package health fields."""

    status: str
    dayi_version: str | None
    python_implementation: str
    python_version: str
    python_supported: bool
    minimum_python: str
    platform: str
    architecture: str
    python_executable: str
    package_path: str | None
    cli_operational: bool


@dataclass(frozen=True)
class ExternalToolDiagnostic:
    """One external executable discovery and version result."""

    tool_id: str
    command: str
    found: bool
    path: str | None
    version: str | None
    probe_status: str
    category: str
    capability: str
    core_required: bool = False


_DEBIAN_KALI_PACKAGES = {
    "exiftool": "libimage-exiftool-perl",
    "exiv2": "exiv2",
    "strings": "binutils",
    "binwalk": "binwalk",
    "steghide": "steghide",
    "stegseek": "stegseek",
    "tesseract": "tesseract-ocr",
    "zbarimg": "zbar-tools",
}


def _external_install_hint(tool: ExternalToolDiagnostic) -> str | None:
    if tool.found or tool.probe_status != "missing":
        return None
    package = _DEBIAN_KALI_PACKAGES.get(tool.tool_id)
    if package is not None:
        return ui_message("doctor.hint.package", package=package)
    if tool.tool_id == "zsteg":
        return ui_message("doctor.hint.zsteg")
    if tool.tool_id == "outguess":
        return ui_message("doctor.hint.outguess")
    return None


@dataclass(frozen=True)
class PythonCapabilityDiagnostic:
    """One optional Python module discovery result."""

    capability_id: str
    import_name: str
    distribution: str
    display_name: str
    available: bool
    version: str | None
    metadata_status: str
    capability: str
    location: str | None
    location_status: str
    core_required: bool = False


@dataclass(frozen=True)
class DoctorReport:
    """Complete deterministic doctor result."""

    overall_status: str
    core_usable: bool
    core: CoreDiagnostic
    external_tools: tuple[ExternalToolDiagnostic, ...]
    python_capabilities: tuple[PythonCapabilityDiagnostic, ...]
    schema_version: int = DOCTOR_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        """Return the stable JSON-compatible diagnostics schema."""
        with use_message_mode("en"):
            tools = [
                {**asdict(item), "hint": _external_install_hint(item)}
                for item in self.external_tools
            ]
        return {
            "schema_version": self.schema_version,
            "overall_status": self.overall_status,
            "core_usable": self.core_usable,
            "core": asdict(self.core),
            "external_tools": tools,
            "python_capabilities": [
                asdict(item) for item in self.python_capabilities
            ],
        }


EXTERNAL_TOOL_DEFINITIONS = (
    ExternalToolDefinition(
        "exiftool", "exiftool", ("-ver",), "format-specific", "metadata analysis"
    ),
    ExternalToolDefinition(
        "exiv2", "exiv2", ("--version",), "format-specific", "image metadata analysis"
    ),
    ExternalToolDefinition(
        "strings", "strings", ("--version",), "core-optional", "printable string extraction"
    ),
    ExternalToolDefinition(
        "binwalk", "binwalk", ("-h",), "format-specific", "embedded-file analysis"
    ),
    ExternalToolDefinition(
        "zsteg", "zsteg", ("--version",), "format-specific", "PNG/BMP steganography"
    ),
    ExternalToolDefinition(
        "steghide", "steghide", ("--version",), "brute-force", "steghide extraction"
    ),
    ExternalToolDefinition(
        "outguess", "outguess", ("-h",), "brute-force", "JPEG outguess extraction"
    ),
    ExternalToolDefinition(
        "stegseek", "stegseek", ("--version",), "brute-force", "fast steghide cracking"
    ),
    ExternalToolDefinition(
        "tesseract", "tesseract", ("--version",), "OCR runtime", "visible-text OCR"
    ),
    ExternalToolDefinition(
        "zbarimg", "zbarimg", ("--version",), "QR runtime", "passive QR fallback"
    ),
)

PYTHON_CAPABILITY_DEFINITIONS = (
    PythonCapabilityDefinition("rich", "rich", "rich", "Rich", "terminal UI"),
    PythonCapabilityDefinition(
        "aiohttp",
        "aiohttp",
        "aiohttp",
        "aiohttp",
        "preferred native notification transport; urllib fallback is built in",
    ),
    PythonCapabilityDefinition(
        "native_notifications",
        "urllib.request",
        "Python standard library",
        "native notifications",
        "native CTFd and Discord notifications",
    ),
    PythonCapabilityDefinition(
        "text_stego",
        "dayi.text_stego",
        "dayi-stego-solver",
        "Text steganography",
        "bounded core text-steganography analysis",
    ),
    PythonCapabilityDefinition(
        "document_stego",
        "dayi.document.openxml",
        "dayi-stego-solver",
        "Document steganography",
        "bounded local Word, spreadsheet, presentation, OpenDocument, and RTF "
        "analysis; network-free",
    ),
    PythonCapabilityDefinition("pillow", "PIL", "Pillow", "Pillow", "OCR image loading"),
    PythonCapabilityDefinition(
        "pytesseract", "pytesseract", "pytesseract", "pytesseract", "OCR bridge"
    ),
    PythonCapabilityDefinition(
        "ocr_runtime",
        "dayi.tools.ocr_scanner",
        "dayi-stego-solver",
        "Advanced OCR",
        "bounded local multi-pass OCR",
    ),
    PythonCapabilityDefinition("pypdf", "pypdf", "pypdf", "pypdf", "PDF analysis"),
    PythonCapabilityDefinition(
        "oletools", "oletools", "oletools", "oletools", "OLE/VBA macro analysis"
    ),
    PythonCapabilityDefinition(
        "qr_analysis",
        "dayi.tools.qr_scanner",
        "dayi-stego-solver",
        "QR analysis",
        "passive local QR decoding with optional backends",
    ),
    PythonCapabilityDefinition(
        "opencv_qr",
        "cv2",
        "opencv-python-headless",
        "OpenCV QR",
        "preferred QR backend",
        ("opencv-python",),
    ),
    PythonCapabilityDefinition(
        "pyzbar_qr", "pyzbar.pyzbar", "pyzbar", "pyzbar QR", "second QR backend"
    ),
    PythonCapabilityDefinition("scapy", "scapy", "scapy", "Scapy", "PCAP analysis"),
    PythonCapabilityDefinition(
        "ctfshit",
        "src.writeup_exporter",
        "csl-ctfshitcli",
        "ctfshit",
        "rich ctfshit writeup exporter",
    ),
)


def _drain_bounded(stream: Any, destination: bytearray) -> None:
    """Drain a subprocess pipe while retaining only a bounded prefix."""
    if stream is None:
        return
    try:
        while True:
            chunk = stream.read(1024)
            if not chunk:
                break
            remaining = VERSION_PROBE_STREAM_BYTES - len(destination)
            if remaining > 0:
                destination.extend(chunk[:remaining])
    except (OSError, ValueError):
        return
    finally:
        try:
            stream.close()
        except (OSError, ValueError):
            pass


def _normalize_version_text(
    stdout: bytes, stderr: bytes, *, max_chars: int | None = VERSION_TEXT_CHARS,
) -> str | None:
    """Return one concise control-free line from bounded probe output."""
    raw = stdout if stdout.strip() else stderr
    text = _ANSI_ESCAPE_PATTERN.sub("", raw.decode("utf-8", errors="replace"))
    for line in text.splitlines():
        cleaned = "".join(
            " " if unicodedata.category(char).startswith("C") else char
            for char in line
        )
        normalized = " ".join(cleaned.split())
        if normalized:
            return normalized[:max_chars]
    return None


def diagnose_external_tool(
    definition: ExternalToolDefinition,
    *,
    which: Callable[[str], str | None] | None = None,
    popen: Callable[..., Any] | None = None,
) -> ExternalToolDiagnostic:
    """Discover and safely probe one static executable definition."""
    which_func = shutil.which if which is None else which
    popen_func = subprocess.Popen if popen is None else popen
    resolved = which_func(definition.command)
    if resolved is None:
        return ExternalToolDiagnostic(
            definition.tool_id,
            definition.command,
            False,
            None,
            None,
            "missing",
            definition.category,
            definition.capability,
        )

    command = [resolved, *definition.version_args]
    stdout_buffer = bytearray()
    stderr_buffer = bytearray()
    try:
        process = popen_func(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            env=external_tool_environment(),
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return ExternalToolDiagnostic(
            definition.tool_id,
            definition.command,
            True,
            resolved,
            None,
            "failed",
            definition.category,
            definition.capability,
        )

    readers = (
        threading.Thread(
            target=_drain_bounded,
            args=(process.stdout, stdout_buffer),
            daemon=True,
        ),
        threading.Thread(
            target=_drain_bounded,
            args=(process.stderr, stderr_buffer),
            daemon=True,
        ),
    )
    for reader in readers:
        reader.start()

    probe_status = "failed"
    return_code: int | None = None
    try:
        return_code = process.wait(timeout=VERSION_PROBE_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        probe_status = "timeout"
        try:
            process.kill()
            process.wait(timeout=1.0)
        except (OSError, subprocess.SubprocessError):
            pass
    except (OSError, subprocess.SubprocessError):
        try:
            process.kill()
        except OSError:
            pass
    finally:
        for reader in readers:
            reader.join(timeout=1.0)

    version = _normalize_version_text(bytes(stdout_buffer), bytes(stderr_buffer))
    if probe_status != "timeout":
        if version is not None:
            probe_status = "ok"
        elif return_code in (None, 0):
            probe_status = "unavailable"

    return ExternalToolDiagnostic(
        definition.tool_id,
        definition.command,
        True,
        resolved,
        version,
        probe_status,
        definition.category,
        definition.capability,
    )


# Scan reports reuse the doctor allowlist and version normalization. Their
# probes have a tighter budget and an isolated environment, since a normal
# scan may be launched from a challenge directory with credentials configured.
SCAN_VERSION_DIRS = (Path("/usr/bin"), Path("/bin"), Path("/usr/local/bin"))
SCAN_VERSION_TIMEOUT_SECONDS = 0.6
SCAN_VERSION_TOTAL_SECONDS = 2.0
_SCAN_WAIT_FLAGS = (
    os.WEXITED | os.WNOHANG | os.WNOWAIT
    if hasattr(os, "waitid") and hasattr(os, "WNOWAIT") else None
)
_VERSION_TOKEN = re.compile(
    r"v?([0-9]+(?:\.[0-9]+)+(?:[a-z]+[0-9]+)?(?:[-+._~][a-z0-9]+)*)",
    re.IGNORECASE | re.ASCII,
)
_SCAN_PYTHON_TOOLS = {
    "python:oletools.olevba": ("oletools",),
    "python:pypdf": ("pypdf",),
    "python:pytesseract": ("pytesseract", "tesseract"),
    "python:scapy.PcapReader": ("scapy",),
}
_SCAN_EXTERNAL_TOOLS = {definition.command: definition for definition in EXTERNAL_TOOL_DEFINITIONS}
ScanVersionCache = dict[str, tuple[Path, Path, FileIdentity, ToolVersion]]


def _scan_version_number(command: str, output: bytes) -> ToolVersion:
    try:
        output.decode("utf-8")
    except UnicodeDecodeError:
        return ToolVersion("unavailable")
    line = _normalize_version_text(output, b"", max_chars=None) or ""
    # Accept a version-only line or a recognizable banner. Numbers later in
    # error messages and prose are not tool versions.
    banner = re.match(
        rf"^(?:GNU )?{re.escape(command)}(?: version)?(?: \([^()]*\))*(?:: *| +)",
        line, re.IGNORECASE,
    )
    if banner is not None:
        tokens = line[banner.end():].split(maxsplit=1)
        line = tokens[0] if tokens else ""
    match = _VERSION_TOKEN.fullmatch(line) if len(line) <= 64 else None
    return ToolVersion("available", match[1]) if match else ToolVersion("unavailable")


def _read_scan_version(
    process: subprocess.Popen[bytes], deadline: float, cancel_event: threading.Event,
) -> tuple[bool, bytes]:
    """Read a fixed total number of bytes, including output from descendants."""
    assert process.stdout is not None
    output = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        while True:
            check_cancelled(cancel_event)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False, bytes(output)
            if not selector.select(min(remaining, 0.05)):
                continue
            chunk = os.read(process.stdout.fileno(), VERSION_PROBE_STREAM_BYTES + 1 - len(output))
            if not chunk:
                break
            output.extend(chunk)
            if len(output) > VERSION_PROBE_STREAM_BYTES:
                return False, bytes(output)

    while True:
        check_cancelled(cancel_event)
        # Keep the exited leader waitable so its PID cannot be reused before
        # cleanup signals the group. poll() reaps it immediately.
        if _SCAN_WAIT_FLAGS is not None:
            exited = os.waitid(os.P_PID, process.pid, _SCAN_WAIT_FLAGS) is not None
        else:
            exited = process.poll() is not None
        if exited:
            return True, bytes(output)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False, bytes(output)
        cancel_event.wait(min(remaining, 0.05))


def _probe_scan_version(
    definition: ExternalToolDefinition,
    selected: Path,
    executable: Path,
    deadline: float,
    cancel_event: threading.Event,
) -> ToolVersion:
    check_cancelled(cancel_event)
    try:
        process = subprocess.Popen(
            [str(selected), *definition.version_args], executable=str(executable),
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            cwd="/", env={"PATH": os.defpath, "LC_ALL": "C"}, start_new_session=True,
        )
    except (OSError, subprocess.SubprocessError):
        return ToolVersion("failed")

    try:
        exited, output = _read_scan_version(process, deadline, cancel_event)
    except OSError:
        return ToolVersion("failed")
    finally:
        if process.returncode is None:
            try:
                if _SCAN_WAIT_FLAGS is not None:
                    # An external child watcher may already have reaped the
                    # leader. In that case waitid raises and we skip the signal.
                    os.waitid(os.P_PID, process.pid, _SCAN_WAIT_FLAGS)
                os.killpg(process.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                process.wait(timeout=0.25)
            except (OSError, subprocess.TimeoutExpired):
                pass
        if process.stdout is not None:
            process.stdout.close()

    if len(output) > VERSION_PROBE_STREAM_BYTES:
        return ToolVersion("output_limit")
    if not exited:
        return ToolVersion("timeout")
    if process.returncode != 0:
        return ToolVersion("failed")
    return _scan_version_number(definition.command, output)


def _scan_external_version(
    definition: ExternalToolDefinition,
    ran: bool,
    target: Path,
    cache: ScanVersionCache,
    deadline: float,
    cancel_event: threading.Event,
) -> ToolVersion:
    found = shutil.which(definition.command)
    if found is None:
        return ToolVersion("missing")
    if not ran or os.name != "posix":
        return ToolVersion("not_probed")
    candidate = Path(found)
    try:
        trusted = {directory.resolve() for directory in SCAN_VERSION_DIRS}
        if not candidate.is_absolute() or candidate.parent not in SCAN_VERSION_DIRS:
            return ToolVersion("untrusted_location")
        executable = candidate.resolve(strict=True)
        target_directory = target.absolute().parent.resolve()
        if executable.parent not in trusted or executable.is_relative_to(target_directory):
            return ToolVersion("untrusted_location")
        info = executable.stat()
        if not stat.S_ISREG(info.st_mode):
            return ToolVersion("untrusted_location")
        # The target may itself be a hard link to an installed executable.
        try:
            target_info = target.stat()
        except OSError:
            target_info = None
        if target_info is not None and os.path.samestat(info, target_info):
            return ToolVersion("untrusted_location")
        identity = file_identity(info)
    except (OSError, RuntimeError):
        return ToolVersion("unavailable")
    previous = cache.get(definition.command)
    cache_key = (candidate, executable, identity)
    if previous is not None and previous[:3] == cache_key:
        return previous[3]
    now = time.monotonic()
    if now >= deadline:
        return ToolVersion("budget_exhausted")
    result = _probe_scan_version(
        definition, candidate, executable, min(deadline, now + SCAN_VERSION_TIMEOUT_SECONDS), cancel_event,
    )
    if result.version is not None:
        try:
            if file_identity(executable.stat()) != identity:
                return ToolVersion("unavailable")
        except OSError:
            return ToolVersion("unavailable")
        cache[definition.command] = (*cache_key, result)
    return result


def scan_tool_versions(
    commands: dict[str, bool], target: Path, cache: ScanVersionCache, cancel_event: threading.Event,
) -> dict[str, ToolVersion]:
    """Observe local versions for known commands, with no plugin-supplied argv."""
    tools: dict[str, bool] = {}
    for command, ran in commands.items():
        for name in _SCAN_PYTHON_TOOLS.get(command, (command,)):
            if name in _SCAN_EXTERNAL_TOOLS or command in _SCAN_PYTHON_TOOLS:
                tools[name] = tools.get(name, False) or ran
    versions = {}
    deadline = time.monotonic() + SCAN_VERSION_TOTAL_SECONDS
    for name, ran in sorted(tools.items()):
        check_cancelled(cancel_event)
        if name in _SCAN_EXTERNAL_TOOLS:
            versions[name] = _scan_external_version(
                _SCAN_EXTERNAL_TOOLS[name], ran, target, cache, deadline, cancel_event,
            )
        else:
            # The optional report field does not search ambient Python metadata.
            versions[name] = ToolVersion("not_probed")
    return versions


def _normal_site_roots() -> tuple[Path, ...]:
    """Return resolved site-package roots without reading environment values."""
    roots: list[Path] = []
    try:
        candidates = [*site.getsitepackages(), site.getusersitepackages()]
    except (AttributeError, OSError):
        candidates = []
    for candidate in candidates:
        try:
            roots.append(Path(candidate).resolve())
        except (OSError, RuntimeError):
            continue
    return tuple(dict.fromkeys(roots))


def _spec_location(spec: Any) -> str | None:
    """Extract one non-executing origin path from an import specification."""
    origin = getattr(spec, "origin", None)
    if origin and origin not in {"built-in", "frozen"}:
        return str(origin)
    locations = getattr(spec, "submodule_search_locations", None)
    if locations:
        try:
            return str(next(iter(locations)))
        except StopIteration:
            return None
    return origin


def _location_status(location: str | None, site_roots: Sequence[Path]) -> str:
    """Qualify whether a discovered module resides in normal site-packages."""
    if not location or location in {"built-in", "frozen"}:
        return "unknown"
    try:
        resolved = Path(location).resolve()
    except (OSError, RuntimeError):
        return "unknown"
    for root in site_roots:
        try:
            resolved.relative_to(root)
            return "site-packages"
        except ValueError:
            continue
    return "outside-site-packages"


def diagnose_python_capability(
    definition: PythonCapabilityDefinition,
    *,
    find_spec: Callable[[str], Any] | None = None,
    distribution_version: Callable[[str], str] | None = None,
    site_roots: Sequence[Path] | None = None,
) -> PythonCapabilityDiagnostic:
    """Discover an optional module without importing or executing it."""
    find_spec_func = importlib.util.find_spec if find_spec is None else find_spec
    version_func = (
        importlib.metadata.version
        if distribution_version is None
        else distribution_version
    )
    roots = _normal_site_roots() if site_roots is None else tuple(site_roots)
    try:
        spec = find_spec_func(definition.import_name)
    except (ImportError, AttributeError, ValueError, ModuleNotFoundError):
        spec = None
        discovery_error = True
    else:
        discovery_error = False

    if spec is None:
        return PythonCapabilityDiagnostic(
            definition.capability_id,
            definition.import_name,
            definition.distribution,
            definition.display_name,
            False,
            None,
            "discovery-error" if discovery_error else "not-installed",
            definition.capability,
            None,
            "unknown",
        )

    location = _spec_location(spec)
    version = None
    metadata_status = "missing"
    selected_distribution = definition.distribution
    for distribution in (
        definition.distribution,
        *definition.distribution_alternatives,
    ):
        try:
            version = version_func(distribution)
        except importlib.metadata.PackageNotFoundError:
            continue
        except Exception:
            metadata_status = "broken"
            selected_distribution = distribution
            break
        metadata_status = "ok"
        selected_distribution = distribution
        break

    return PythonCapabilityDiagnostic(
        definition.capability_id,
        definition.import_name,
        selected_distribution,
        definition.display_name,
        True,
        version,
        metadata_status,
        definition.capability,
        location,
        _location_status(location, roots),
    )


def diagnose_opencv_qr_capability(
    definition: PythonCapabilityDefinition,
) -> PythonCapabilityDiagnostic:
    """Validate both OpenCV distribution identity and the QR API surface."""
    diagnostic = diagnose_python_capability(definition)
    if not diagnostic.available:
        return diagnostic
    try:
        module = importlib.import_module("cv2")
    except Exception:
        return PythonCapabilityDiagnostic(
            **{
                **asdict(diagnostic),
                "available": False,
                "metadata_status": "import-failed",
                "capability": "OpenCV module metadata exists but import failed",
            }
        )
    if not callable(getattr(module, "QRCodeDetector", None)):
        return PythonCapabilityDiagnostic(
            **{
                **asdict(diagnostic),
                "available": False,
                "metadata_status": "api-missing",
                "capability": "OpenCV is installed but QRCodeDetector is unavailable",
            }
        )
    return diagnostic


def diagnose_ctfshit_capability(
    explicit_path: Path | str | None = None,
    *,
    path_source: str | None = None,
) -> PythonCapabilityDiagnostic:
    """Locate the optional ctfshit exporter without importing or invoking it."""
    try:
        resolution = inspect_writeup_exporter(explicit_path=explicit_path)
    except Exception:
        source = (
            "environment-configured"
            if path_source == "environment"
            else "explicit-path"
            if explicit_path is not None
            else "unavailable"
        )
        return PythonCapabilityDiagnostic(
            capability_id="ctfshit",
            import_name="src.writeup_exporter",
            distribution="csl-ctfshitcli",
            display_name="ctfshit writeup exporter",
            available=False,
            version=None,
            metadata_status="import-failed",
            capability=(
                "built-in Markdown fallback active — "
                "ctfshit exporter resolution failed"
            ),
            location=None,
            location_status=source,
        )

    source = resolution.source_kind
    if source == "explicit-path" and path_source == "environment":
        source = "environment-configured"
    capability = (
        "rich ctfshit writeup exporter available"
        if resolution.available
        else "built-in Markdown fallback active"
    )
    return PythonCapabilityDiagnostic(
        capability_id="ctfshit",
        import_name="src.writeup_exporter",
        distribution="csl-ctfshitcli",
        display_name="ctfshit writeup exporter",
        available=resolution.available,
        version=None,
        metadata_status=resolution.status_code,
        capability=f"{capability} — {resolution.safe_detail}",
        location=None,
        location_status=source,
    )


def diagnose_native_notification_capability() -> PythonCapabilityDiagnostic:
    """Inspect native notification transport and environment without networking."""
    diagnostic = inspect_native_notification_configuration()
    transport_label = (
        "aiohttp" if diagnostic.transport == "aiohttp" else "urllib fallback"
    )
    return PythonCapabilityDiagnostic(
        capability_id="native_notifications",
        import_name=(
            "aiohttp" if diagnostic.transport == "aiohttp" else "urllib.request"
        ),
        distribution=(
            "aiohttp"
            if diagnostic.transport == "aiohttp"
            else "Python standard library"
        ),
        display_name="native notifications",
        available=True,
        version=None,
        metadata_status="ok",
        capability=(
            f"native notifications available via {transport_label}; "
            f"CTFd configuration: {diagnostic.ctfd_status}; "
            f"Discord configuration: {diagnostic.discord_status}; "
            "local validation only — reachability and credentials were not tested"
        ),
        location=None,
        location_status=(
            "aiohttp" if diagnostic.transport == "aiohttp" else "urllib-fallback"
        ),
    )


def diagnose_qr_capability() -> PythonCapabilityDiagnostic:
    """Select QR capability exactly as runtime does, without scanning an image."""
    from dayi.tools.qr_scanner import select_qr_backend

    backend = select_qr_backend()
    if backend is None:
        return PythonCapabilityDiagnostic(
            capability_id="qr_analysis",
            import_name="dayi.tools.qr_scanner",
            distribution="dayi-stego-solver",
            display_name="QR analysis",
            available=False,
            version=None,
            metadata_status="backend-unavailable",
            capability="passive local QR analysis unavailable; install OpenCV, pyzbar/zbar, or zbarimg",
            location=None,
            location_status="unavailable",
        )
    return PythonCapabilityDiagnostic(
        capability_id="qr_analysis",
        import_name="dayi.tools.qr_scanner",
        distribution="dayi-stego-solver",
        display_name="QR analysis",
        available=True,
        version=None,
        metadata_status="ok",
        capability=(
            f"passive local QR analysis available via {backend.name}; "
            "decoded URLs and payloads are never opened or executed"
        ),
        location=None,
        location_status=backend.name,
    )


def diagnose_ocr_capability(
    requested_language: str = "eng",
) -> PythonCapabilityDiagnostic:
    """Inspect local OCR APIs and language packs without scanning a target."""
    module_names = ("PIL", "pytesseract")
    try:
        modules_present = all(
            importlib.util.find_spec(name) is not None for name in module_names
        )
    except (ImportError, ModuleNotFoundError, ValueError):
        modules_present = False
    executable_present = shutil.which("tesseract") is not None
    languages: list[str] | None = None
    if modules_present and executable_present:
        executable = shutil.which("tesseract")
        stdout_buffer = bytearray()
        stderr_buffer = bytearray()
        process = None
        readers: tuple[threading.Thread, ...] = ()
        try:
            process = subprocess.Popen(
                [str(executable), "--list-langs"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                env=external_tool_environment(),
            )
            readers = (
                threading.Thread(
                    target=_drain_bounded,
                    args=(process.stdout, stdout_buffer),
                    daemon=True,
                ),
                threading.Thread(
                    target=_drain_bounded,
                    args=(process.stderr, stderr_buffer),
                    daemon=True,
                ),
            )
            for reader in readers:
                reader.start()
            process.wait(timeout=VERSION_PROBE_TIMEOUT_SECONDS)
            for reader in readers:
                reader.join(timeout=1.0)
            languages = sorted(
                {
                    line.strip()
                    for line in stdout_buffer.decode(
                        "utf-8", errors="replace"
                    ).splitlines()[1:65]
                    if re.fullmatch(r"[A-Za-z0-9_-]+", line.strip())
                }
            )
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            if process is not None:
                try:
                    process.kill()
                    process.wait(timeout=1.0)
                except (OSError, subprocess.SubprocessError):
                    pass
            languages = None
        finally:
            for reader in readers:
                reader.join(timeout=1.0)
    available = modules_present and executable_present
    missing_requested = bool(
        available and languages is not None
        and any(item not in languages for item in requested_language.split("+"))
    )
    if not available:
        status = "runtime-unavailable"
        detail = (
            "bounded local OCR unavailable; Pillow, pytesseract, and "
            "Tesseract are optional"
        )
    elif missing_requested:
        status = "language-missing"
        detail = (
            "local OCR available; requested/default language unavailable: "
            f"{requested_language}"
        )
    else:
        status = "ok"
        language_detail = (
            ", ".join(languages) if languages is not None else "not safely discoverable"
        )
        detail = (
            f"bounded local OCR available; requested/default language: {requested_language}; "
            f"installed languages: {language_detail}"
        )
    return PythonCapabilityDiagnostic(
        capability_id="ocr_runtime",
        import_name="dayi.tools.ocr_scanner",
        distribution="dayi-stego-solver",
        display_name="Advanced OCR",
        available=available and not missing_requested,
        version=None,
        metadata_status=status,
        capability=detail,
        location=None,
        location_status="local",
    )


def diagnose_core(
    *,
    version_info: Sequence[int] | None = None,
    dayi_version: str | None = __version__,
    package_path: str | None = None,
    cli_operational: bool | None = None,
) -> CoreDiagnostic:
    """Inspect the dependency-free runtime invariants required for scans."""
    active_version = sys.version_info if version_info is None else version_info
    python_supported = (
        MIN_SUPPORTED_PYTHON
        <= tuple(active_version[:2])
        <= MAX_SUPPORTED_PYTHON
    )
    if package_path is None:
        try:
            package_path = str(Path(__file__).resolve().parent)
        except (OSError, RuntimeError):
            package_path = None
    if cli_operational is None:
        try:
            cli_operational = importlib.util.find_spec("dayi.cli") is not None
        except (ImportError, AttributeError, ValueError):
            cli_operational = False
    status = (
        "healthy"
        if python_supported and bool(dayi_version) and package_path is not None
        and cli_operational
        else "unhealthy"
    )
    return CoreDiagnostic(
        status=status,
        dayi_version=dayi_version or None,
        python_implementation=platform.python_implementation(),
        python_version=platform.python_version(),
        python_supported=python_supported,
        minimum_python=".".join(str(item) for item in MIN_SUPPORTED_PYTHON),
        platform=platform.system() or os.name,
        architecture=platform.machine() or "unknown",
        python_executable=sys.executable,
        package_path=package_path,
        cli_operational=bool(cli_operational),
    )


def build_doctor_report(
    core: CoreDiagnostic,
    external_tools: Sequence[ExternalToolDiagnostic],
    python_capabilities: Sequence[PythonCapabilityDiagnostic],
) -> DoctorReport:
    """Calculate overall health without making optional tools core requirements."""
    core_usable = core.status == "healthy"
    optional_issue = any(
        not item.found or item.probe_status != "ok" for item in external_tools
    ) or any(
        not item.available or item.metadata_status != "ok"
        for item in python_capabilities
    )
    overall_status = (
        "unhealthy" if not core_usable else "degraded" if optional_issue else "healthy"
    )
    return DoctorReport(
        overall_status=overall_status,
        core_usable=core_usable,
        core=core,
        external_tools=tuple(external_tools),
        python_capabilities=tuple(python_capabilities),
    )


def run_diagnostics(
    *,
    ctfshit_path: Path | str | None = None,
    ctfshit_path_source: str | None = None,
) -> DoctorReport:
    """Collect diagnostics without network access or invoking optional exporters."""
    core = diagnose_core()
    external = tuple(
        diagnose_external_tool(definition)
        for definition in EXTERNAL_TOOL_DEFINITIONS
    )
    capabilities_list: list[PythonCapabilityDiagnostic] = []
    for definition in PYTHON_CAPABILITY_DEFINITIONS:
        if definition.capability_id == "ctfshit":
            capability = diagnose_ctfshit_capability(
                ctfshit_path,
                path_source=ctfshit_path_source,
            )
        elif definition.capability_id == "native_notifications":
            capability = diagnose_native_notification_capability()
        elif definition.capability_id == "qr_analysis":
            capability = diagnose_qr_capability()
        elif definition.capability_id == "ocr_runtime":
            capability = diagnose_ocr_capability()
        elif definition.capability_id == "opencv_qr":
            capability = diagnose_opencv_qr_capability(definition)
        else:
            capability = diagnose_python_capability(definition)
        capabilities_list.append(capability)
    capabilities = tuple(capabilities_list)
    return build_doctor_report(core, external, capabilities)


def doctor_exit_code(report: DoctorReport) -> int:
    """Return zero for usable core installations and one for unhealthy core."""
    return 0 if report.core_usable else 1


def render_plain(report: DoctorReport) -> str:
    """Render precise zero-dependency diagnostics with a restrained Dayı voice."""
    supported = "supported" if report.core.python_supported else "unsupported"
    lines = [
        ui_message("doctor.title"),
        "",
        ui_message("doctor.core"),
        ui_message("doctor.core_status", status=report.core.status),
        ui_message("doctor.version", version=report.core.dayi_version or 'unavailable'),
        (
            f"  Python: {report.core.python_implementation} "
            f"{report.core.python_version} — {supported}"
        ),
        ui_message("doctor.min_python", version=report.core.minimum_python),
        ui_message("doctor.max_python", version='.'.join((str(item) for item in MAX_SUPPORTED_PYTHON))),
        f"  Platform: {report.core.platform} {report.core.architecture}",
        ui_message("doctor.executable", path=report.core.python_executable),
        ui_message("doctor.package", path=report.core.package_path or 'unavailable'),
        ui_message("doctor.cli", status='operational' if report.core.cli_operational else 'broken'),
        "",
        ui_message("doctor.tools"),
    ]
    for item in report.external_tools:
        state = "found" if item.found else "missing"
        version = item.version or item.probe_status
        path = item.path or "optional"
        lines.append(
            f"  {item.tool_id:<10} {state:<7} {path} — {version} "
            f"[{item.category}; {item.capability}]"
        )
        hint = _external_install_hint(item)
        if hint is not None:
            lines.append(ui_message("doctor.hint.line", hint=hint))
    lines.extend(("", ui_message("doctor.capabilities")))
    for item in report.python_capabilities:
        state = "available" if item.available else "missing"
        version = item.version or item.metadata_status
        location_status = (
            item.location_status.replace("-", " ")
            if item.capability_id == "ctfshit"
            else item.location_status
        )
        location_note = (
            f"; {location_status}"
            if item.available or item.capability_id == "ctfshit"
            else ""
        )
        if item.capability_id in {"ctfshit", "native_notifications"}:
            lines.append(
                f"  {item.display_name}: {item.capability}{location_note}"
            )
            continue
        lines.append(
            f"  {item.display_name:<12} {state:<9} {version} — "
            f"{item.capability}{location_note}"
        )
    lines.extend(("", ui_message("doctor.overall", status=report.overall_status)))
    if report.core_usable:
        lines.append(
            ui_message("doctor.healthy")
        )
    else:
        lines.append(
            ui_message("doctor.unhealthy")
        )
    return "\n".join(lines)


def render_json(report: DoctorReport) -> str:
    """Render deterministic diagnostics JSON without terminal decoration."""
    return json.dumps(report.to_dict(), ensure_ascii=False, indent=2)
