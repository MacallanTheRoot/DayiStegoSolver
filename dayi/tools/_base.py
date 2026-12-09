"""
dayi/tools/_base.py
~~~~~~~~~~~~~~~~~~~~
Shared subprocess execution primitives used by all tool modules.

Provides:
  - FileType: enum of supported container formats detected via magic bytes
  - get_file_type(): header-based (not extension-based) format detection
  - async_run_command(): async subprocess with bounded output + robust tree cleanup
  - is_tool_available(): shutil.which check for graceful skip
  - iter_wordlist_lines(): memory-efficient streaming line iterator
  - sanitize_token(): strip non-printable/control chars from mini-wordlist tokens
  - make_skipped_result(): factory for skipped ToolResult instances

ROBUSTNESS (Zombie Process Fix):
    Each POSIX tool starts in a new session. Timeout or cancellation signals
    the entire process group, escalates from SIGTERM to SIGKILL, and always
    awaits the direct child so descendants and zombies cannot leak.

ROBUSTNESS (Token Sanitization):
    sanitize_token() strips null bytes, control characters, and any
    non-printable bytes from mini-wordlist candidate strings before they
    are passed as subprocess arguments to steghide/outguess. This prevents
    binary garbage from strings/binwalk output from crashing those tools.
"""
import asyncio
import gzip
import io
import logging
import multiprocessing
import os
import pickle
import shutil
import signal
import sys
import time
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Iterator, Optional, Protocol, TypeVar

from dayi.messages import message as ui_message
from dayi._spawn import INTEGRATION_CREDENTIAL_VARIABLES, start_spawn_process
from dayi.filetype import FileFormat, detect_format
from dayi.reporter import ToolResult
from dayi.scanner import AnalysisLimit, record_analysis_limit

logger = logging.getLogger("dayi")

# Retain at most 10 MiB from each subprocess stream while continuing to drain it.
PIPE_OUTPUT_LIMIT: int = 10 * 1024 * 1024
PIPE_BUFFER_LIMIT: int = 64 * 1024
MAX_WORDLIST_LINE_CHARS: int = 1_024

# Bounded probe large enough for deterministic text classification after magic checks.
_MAGIC_READ_BYTES: int = 4 * 1024

# Resource limits for external tools (POSIX). Generous so that legitimate
# inputs are unaffected; they bound a tool that misbehaves on crafted input.
# Descendants inherit them. Existing lower limits are never raised.
EXTERNAL_TOOL_LIMITS_ENABLED: bool = True
EXTERNAL_TOOL_MEMORY_BYTES: int = 4 * 1024 * 1024 * 1024  # RLIMIT_AS
EXTERNAL_TOOL_CPU_SECONDS: int = 3600  # RLIMIT_CPU (SIGKILL one second later)
EXTERNAL_TOOL_FILE_BYTES: int = 512 * 1024 * 1024  # RLIMIT_FSIZE, per file

# INTEGRATION_CREDENTIAL_VARIABLES (from dayi._spawn) are removed from the
# environment external tools receive; everything else is passed on.


def external_tool_environment() -> dict[str, str]:
    """Return a copy of the environment without integration credentials.

    Another thread may set or remove a variable meanwhile (``start_spawn_process``
    does so with PYTHONSAFEPATH); a variable removed after the names were listed
    is left out instead of raising KeyError.
    """
    environment = {}
    for name in list(os.environ):
        value = os.environ.get(name)
        if value is not None and name not in INTEGRATION_CREDENTIAL_VARIABLES:
            environment[name] = value
    return environment

# util-linux prlimit(1) is used by absolute path only. Without it, a minimal
# isolated Python process sets the limits and replaces itself with the tool.
_PRLIMIT_CANDIDATES: tuple[str, ...] = ("/usr/bin/prlimit", "/bin/prlimit")
# Python ignores SIGPIPE and SIGXFSZ, and exec keeps ignored signals, so the
# wrapper restores them as subprocess does for a directly started tool.
_LIMIT_WRAPPER = (
    "import os,resource,signal,sys\n"
    "for n in ('SIGPIPE','SIGXFZ','SIGXFSZ'):\n"
    " if hasattr(signal,n):signal.signal(getattr(signal,n),signal.SIG_DFL)\n"
    "a=[int(v) for v in sys.argv[1:7]]\n"
    "resource.setrlimit(resource.RLIMIT_AS,(a[0],a[1]))\n"
    "resource.setrlimit(resource.RLIMIT_CPU,(a[2],a[3]))\n"
    "resource.setrlimit(resource.RLIMIT_FSIZE,(a[4],a[5]))\n"
    "os.execv(sys.argv[7],sys.argv[7:])\n"
)

# Grace period between SIGTERM and SIGKILL during zombie-process cleanup
_KILL_GRACE_SECONDS: float = 2.0

# Timeout for proc.wait() after kill — guards against kernel-level zombie stalls
_ISOLATED_MEMORY_BYTES = 768 * 1024 * 1024
_ISOLATED_REQUEST_BYTES = 1024 * 1024
_ISOLATED_RESPONSE_BYTES = 64 * 1024 * 1024
_ISOLATED_POLL_SECONDS = 0.01
_ISOLATED_KILL_GRACE_SECONDS = 0.25

# The only classes the parent rebuilds from a worker result (TM-C08). Plain
# containers, numbers, strings and bytes need no class lookup. Anything else
# is rejected before it is constructed, so a compromised worker cannot make
# the parent import or call other objects. Unpickled instances are restored
# from their fields without running ``__init__``.
_ISOLATED_RESULT_CLASSES: frozenset[tuple[str, str]] = frozenset({
    ("dayi.document.model", "DocumentAnalysis"),
    ("dayi.document.model", "DocumentFinding"),
    ("dayi.document.model", "ExtractedDocumentArtifact"),
    ("dayi.image_analysis", "OCRFinding"),
    ("dayi.image_analysis", "OCRVariant"),
    ("dayi.integrations", "_HttpResponse"),
    ("dayi.text_stego", "DecodeCandidate"),
    ("dayi.text_stego", "TextInput"),
    ("dayi.text_stego", "TextStegoAnalysis"),
    ("dayi.tools.ole_scanner", "OLEExtraction"),
    ("dayi.tools.pcap_scanner", "PCAPExtraction"),
    ("dayi.tools.pdf_scanner", "PDFExtraction"),
    ("dayi.tools.qr_scanner", "_DecodedSymbol"),
    ("pathlib", "PosixPath"),
    ("pathlib", "WindowsPath"),
    ("pathlib._local", "PosixPath"),  # Python 3.13
    ("pathlib._local", "WindowsPath"),
})

# Exceptions cross the boundary as plain data: the class names of the
# exception's MRO, its arguments when they are plain values, its message, and
# for URLError the same record for ``reason``. The parent raises only the
# classes listed here. For any other class it raises the first listed class
# in the MRO with the worker's class name as text ("Name: message") and in
# ``worker_exception_type``; worker-supplied names are never used to create or
# look up anything else. KeyboardInterrupt and SystemExit are the only listed
# classes outside Exception, so other worker errors cannot end a scan.
_ISOLATED_EXCEPTION_CLASSES: frozenset[str] = frozenset(
    {
        f"builtins:{name}"
        for name in (
            "Exception", "KeyboardInterrupt", "SystemExit",
            "ArithmeticError", "AssertionError", "AttributeError", "BufferError",
            "EOFError", "FloatingPointError", "ImportError", "IndexError",
            "KeyError", "LookupError", "MemoryError", "ModuleNotFoundError",
            "NameError", "NotImplementedError", "OverflowError", "RecursionError",
            "ReferenceError", "RuntimeError", "SystemError", "TypeError",
            "UnicodeError", "ValueError", "ZeroDivisionError",
            "OSError", "BlockingIOError", "BrokenPipeError", "ChildProcessError",
            "ConnectionAbortedError", "ConnectionError", "ConnectionRefusedError",
            "ConnectionResetError", "FileExistsError", "FileNotFoundError",
            "InterruptedError", "IsADirectoryError", "NotADirectoryError",
            "PermissionError", "ProcessLookupError", "TimeoutError",
        )
    }
    | {
        "asyncio.exceptions:TimeoutError",  # distinct from TimeoutError on 3.10
        "urllib.error:URLError",
        "dayi.image_analysis:ImageSafetyError",
        "dayi.document.detect:UnsafeOpenXML",
        "dayi.document.rtf:UnsafeRTF",
        "dayi.tools.ole_scanner:OLESafetyError",
        "dayi.tools.ole_scanner:UnsupportedOfficeFile",
        "dayi.tools.pcap_scanner:PCAPSafetyError",
        "dayi.tools.pdf_scanner:EncryptedPDFError",
        "dayi.tools.pdf_scanner:PDFSafetyError",
    }
)
_PLAIN_TYPES = (str, int, float, bool, type(None))
_MAX_EXCEPTION_MRO = 32
_MAX_EXCEPTION_NAME = 256
_T = TypeVar("_T")


class StreamObserver(Protocol):
    """Policy-neutral callback contract for incrementally drained bytes."""

    def feed(self, chunk: bytes) -> None:
        """Observe one non-empty stream chunk."""

    def finish(self) -> None:
        """Flush any bounded decoder state after end-of-stream."""


def _isolated_worker_entry(
    connection: Any,
    worker: Callable[..., Any],
    args: tuple[Any, ...],
    memory_bytes: int,
    cpu_seconds: int,
    max_response_bytes: int,
) -> None:
    """Execute a parser worker under resource limits and bounded IPC."""
    sink = None
    try:
        # Only this worker's copy changes; programs it starts inherit it.
        for name in INTEGRATION_CREDENTIAL_VARIABLES:
            os.environ.pop(name, None)
        if os.name == "posix":
            os.setsid()
            try:
                import resource

                resource.setrlimit(resource.RLIMIT_AS, (memory_bytes, memory_bytes))
                resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds + 1))
                resource.setrlimit(resource.RLIMIT_FSIZE, (256 * 1024 * 1024,) * 2)
                resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
            except (ImportError, OSError, ValueError):
                pass
        sink = open(os.devnull, "w", encoding="utf-8")
        sys.stdout = sink
        sys.stderr = sink
        message: tuple[bool, Any] = (True, worker(*args))
    except BaseException as exc:
        message = (False, _exception_record(exc))
    try:
        payload = pickle.dumps(message, protocol=pickle.HIGHEST_PROTOCOL)
        if len(payload) > max_response_bytes:
            payload = pickle.dumps(
                (False, _exception_record(
                    RuntimeError("isolated worker response exceeded limit")
                )),
                protocol=pickle.HIGHEST_PROTOCOL,
            )
        connection.send_bytes(payload)
    except Exception:
        pass
    finally:
        connection.close()
        if sink is not None:
            sink.close()


def _exception_record(exc: BaseException, depth: int = 0) -> tuple[Any, ...]:
    """Describe ``exc`` with plain values only (worker side)."""
    names = [
        f"{cls.__module__}:{cls.__qualname__}"
        for cls in type(exc).__mro__[:_MAX_EXCEPTION_MRO]
        if issubclass(cls, BaseException)
    ]
    args = exc.args if all(isinstance(a, _PLAIN_TYPES) for a in exc.args) else None
    try:
        text = str(exc)
    except Exception:
        text = ""
    import urllib.error

    reason = exc.reason if isinstance(exc, urllib.error.URLError) else None
    reason_record = (
        _exception_record(reason, depth + 1)
        if depth == 0 and isinstance(reason, BaseException)
        else None
    )
    return (tuple(names), args, text, reason_record)


def _allowed_exception_class(name: object) -> type[BaseException] | None:
    """Resolve an allowed class from modules Dayı has already imported."""
    if not isinstance(name, str) or name not in _ISOLATED_EXCEPTION_CLASSES:
        return None
    module_name, _, qualname = name.partition(":")
    value = getattr(sys.modules.get(module_name), qualname, None)
    if isinstance(value, type) and issubclass(value, BaseException):
        return value
    return None


def _exception_from_record(record: object, depth: int = 0) -> BaseException:
    """Rebuild a worker exception from its plain-data record (parent side)."""
    if not (
        isinstance(record, tuple) and len(record) == 4
        and isinstance(record[0], tuple) and 0 < len(record[0]) <= _MAX_EXCEPTION_MRO
        and all(
            isinstance(name, str) and len(name) <= _MAX_EXCEPTION_NAME
            for name in record[0]
        )
        and (record[1] is None or (
            isinstance(record[1], tuple)
            and all(isinstance(a, _PLAIN_TYPES) for a in record[1])
        ))
        and isinstance(record[2], str)
    ):
        raise RuntimeError("isolated worker response is invalid")
    names, args, text, reason_record = record
    reason = (
        _exception_from_record(reason_record, depth + 1)
        if depth == 0 and reason_record is not None
        else None
    )
    # Shown in messages only; never used to look anything up.
    shown = names[0].rpartition(":")[2].rpartition(".")[2]
    if not (shown.isascii() and shown.isidentifier()):
        shown = "unknown"
    for index, name in enumerate(names):
        cls = _allowed_exception_class(name)
        if cls is None:
            continue
        if index == 0:
            attempts: tuple[tuple[Any, ...] | None, ...] = (
                (reason,) if reason is not None else None, args, (text,),
            )
        else:
            attempts = ((f"{shown}: {text}",),)
        for attempt in attempts:
            if attempt is None:
                continue
            try:
                exception = cls(*attempt)
            except Exception:
                continue
            if index:
                exception.worker_exception_type = names[0]  # type: ignore[attr-defined]
            return exception
    exception = RuntimeError(f"isolated worker failed: {shown}: {text}")
    exception.worker_exception_type = names[0]  # type: ignore[attr-defined]
    return exception


class _ResultUnpickler(pickle._Unpickler):  # type: ignore[misc]
    """Pure-Python unpickler: unlike the C one, it lets BUILD be checked.

    BUILD applies state with setattr, so on an allowed class object (rather
    than an instance) it would change that class in the parent.
    """

    dispatch = dict(pickle._Unpickler.dispatch)  # type: ignore[attr-defined]
    stack: list[Any]  # set by the pure-Python unpickler while loading

    def find_class(self, module: str, name: str) -> Any:
        if (module, name) not in _ISOLATED_RESULT_CLASSES:
            raise pickle.UnpicklingError("disallowed object")
        return super().find_class(module, name)

    def persistent_load(self, pid: Any) -> Any:
        raise pickle.UnpicklingError("disallowed object")

    def get_extension(self, code: int) -> None:
        # EXT1/EXT2/EXT4 can return an object from copyreg's shared cache
        # without calling find_class; worker results never use them.
        raise pickle.UnpicklingError("disallowed object")

    def load_build(self) -> None:
        if len(self.stack) < 2 or isinstance(self.stack[-2], type):
            raise pickle.UnpicklingError("disallowed object")
        pickle._Unpickler.load_build(self)  # type: ignore[attr-defined]

    dispatch[pickle.BUILD[0]] = load_build  # type: ignore[assignment]


def _decode_isolated_response(payload: bytes) -> Any:
    """Return the worker result, or raise the worker's exception (parent side)."""
    try:
        message = _ResultUnpickler(io.BytesIO(payload)).load()
    except pickle.UnpicklingError as exc:
        if str(exc) == "disallowed object":
            raise RuntimeError(
                "isolated worker response contains a disallowed object"
            ) from None
        raise RuntimeError("isolated worker response is invalid") from None
    except Exception:
        raise RuntimeError("isolated worker response is invalid") from None
    if not (isinstance(message, tuple) and len(message) == 2
            and isinstance(message[0], bool)):
        raise RuntimeError("isolated worker response is invalid")
    if message[0]:
        return message[1]
    raise _exception_from_record(message[1])


def _stop_isolated_process(process: multiprocessing.Process) -> None:
    """Terminate, kill, and reap one isolated worker without leaving children."""
    if not process.is_alive():
        process.join(timeout=_ISOLATED_KILL_GRACE_SECONDS)
        return
    if os.name == "posix":
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            process.terminate()
    else:
        process.terminate()
    process.join(timeout=_ISOLATED_KILL_GRACE_SECONDS)
    if process.is_alive():
        if os.name == "posix":
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                process.kill()
        else:
            process.kill()
        process.join(timeout=1.0)


async def async_run_isolated(
    worker: Callable[..., _T],
    *args: Any,
    timeout: float,
    memory_bytes: int = _ISOLATED_MEMORY_BYTES,
    max_response_bytes: int = _ISOLATED_RESPONSE_BYTES,
) -> _T:
    """Run one parser in a spawn-compatible, killable bounded process."""
    bounded_timeout = max(0.01, timeout)
    bounded_response = max(1024, max_response_bytes)
    try:
        request_size = len(
            pickle.dumps((worker, args), protocol=pickle.HIGHEST_PROTOCOL)
        )
    except (pickle.PickleError, TypeError, AttributeError) as exc:
        raise TypeError("isolated worker request is not serializable") from exc
    if request_size > _ISOLATED_REQUEST_BYTES:
        raise ValueError("isolated worker request exceeded limit")
    context = multiprocessing.get_context("spawn")
    parent, child = context.Pipe(duplex=False)
    process = context.Process(
        target=_isolated_worker_entry,
        args=(
            child,
            worker,
            args,
            memory_bytes,
            max(1, int(bounded_timeout) + 1),
            bounded_response,
        ),
        daemon=True,
    )
    try:
        start_spawn_process(process)
        child.close()
        deadline = time.monotonic() + bounded_timeout
        while not parent.poll():
            if not process.is_alive():
                if parent.poll():
                    break
                raise RuntimeError("isolated worker exited without a response")
            if time.monotonic() >= deadline:
                raise asyncio.TimeoutError
            await asyncio.sleep(
                min(_ISOLATED_POLL_SECONDS, max(0.0, deadline - time.monotonic()))
            )
        try:
            payload = parent.recv_bytes(bounded_response)
        except (EOFError, OSError):
            raise RuntimeError("isolated worker response is invalid") from None
    except BaseException:
        if process.pid is not None:
            _stop_isolated_process(process)
        raise
    finally:
        parent.close()
        child.close()
    process.join(timeout=_ISOLATED_KILL_GRACE_SECONDS)
    if process.is_alive():
        _stop_isolated_process(process)
    return _decode_isolated_response(payload)


# ---------------------------------------------------------------------------
# File format detection via magic bytes (never trust extensions or MIME types)
# ---------------------------------------------------------------------------

class FileType(str, Enum):
    """
    Container format identified from the file's magic bytes.
    Tool compatibility is determined against this enum, not file extensions.
    """
    JPEG    = "JPEG"
    PNG     = "PNG"
    BMP     = "BMP"
    WAV     = "WAV"
    ZIP     = "ZIP"
    TEXT    = "TEXT"
    UNKNOWN = "UNKNOWN"


# Central signatures (dayi.filetype) that map to a carrier FileType.
_FILE_TYPES: dict[FileFormat, FileType] = {
    FileFormat.JPEG: FileType.JPEG,
    FileFormat.PNG: FileType.PNG,
    FileFormat.BMP: FileType.BMP,
    FileFormat.WAV: FileType.WAV,
    FileFormat.ZIP: FileType.ZIP,
}


def _looks_like_utf8_text(data: bytes) -> bool:
    """Classify bounded UTF-8 content without trusting the filename extension."""
    if not data or b"\x00" in data:
        return False
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return False
    if not text:
        return False
    printable = sum(
        character in "\n\r\t" or character.isprintable()
        for character in text
    )
    return printable / len(text) >= 0.85


def get_file_type(path: Path) -> FileType:
    """
    Identify a file's format by reading its leading magic bytes.

    Never relies on file extensions or MIME type headers — those are trivially
    spoofed in CTF challenges. Reads a bounded prefix, checks the signatures
    below in the central table (dayi.filetype), and then classifies strongly
    printable UTF-8 content.

    Supported signatures:
      - JPEG : FF D8 FF              (offset 0)
      - PNG  : 89 50 4E 47 0D 0A 1A 0A  (offset 0)
      - BMP  : 42 4D                 (offset 0, "BM")
      - WAV  : 52 49 46 46 ... 57 41 56 45  (RIFF at 0, WAVE at 8)
      - ZIP  : 50 4B 03 04           (offset 0, PK\\x03\\x04)
      - TEXT : valid, strongly printable UTF-8 content

    Args:
        path: Path to the file to inspect.

    Returns:
        Detected FileType; FileType.UNKNOWN if no signature matches or file
        is unreadable.
    """
    try:
        with path.open("rb") as source:
            header = source.read(_MAGIC_READ_BYTES)
    except OSError as exc:
        logger.debug(f"[get_file_type] Dosyanın başı okunamadı yeğenim ({path}): {exc}")
        return FileType.UNKNOWN

    detected = _FILE_TYPES.get(detect_format(header))
    # A ZIP carrier needs a local file header; the central table also accepts
    # the empty-archive and spanned-archive markers.
    if detected is FileType.ZIP and not header.startswith(b"PK\x03\x04"):
        detected = None
    if detected is not None:
        return detected

    if _looks_like_utf8_text(header):
        return FileType.TEXT

    return FileType.UNKNOWN


def describe_file_type(ft: FileType) -> str:
    """Return a human-readable Turkish label for use in Dayı persona log messages."""
    labels: dict[FileType, str] = {
        FileType.JPEG:    "JPEG",
        FileType.PNG:     "PNG",
        FileType.BMP:     "BMP",
        FileType.WAV:     "WAV",
        FileType.ZIP:     "ZIP",
        FileType.TEXT:    "UTF-8 text",
        FileType.UNKNOWN: "bilinmeyen",
    }
    return labels.get(ft, "bilinmeyen")


# ---------------------------------------------------------------------------
# Token sanitization for mini-wordlist entries
# ---------------------------------------------------------------------------

def sanitize_token(token: str) -> str | None:
    """
    Sanitize a candidate password token extracted from tool output.

    Removes or rejects strings that would corrupt subprocess argument lists:
      - Null bytes (\\x00) → terminate C strings inside subprocess exec
      - Control characters (\\x01–\\x1F, \\x7F) → can corrupt terminal/pipes
      - Non-printable Unicode → likely binary garbage from strings/binwalk output

    Args:
        token: Raw token string from mini-wordlist extraction.

    Returns:
        Sanitized token if it passes all checks, None if it should be discarded.
    """
    if not token:
        return None

    # Hard reject: null bytes are never valid in subprocess argument strings.
    # They terminate C strings and would silently truncate the password.
    if "\x00" in token:
        logger.debug(f"[sanitize_token] NUL içeren adayı eledim yeğenim: {token[:20]!r}")
        return None

    # Strip C0 control characters (0x01–0x1F) and DEL (0x7F).
    # Keep printable ASCII (0x20–0x7E) only.
    cleaned = "".join(
        ch for ch in token
        if 0x20 <= ord(ch) <= 0x7E
    )

    # Discard if more than 20% of the original characters were stripped —
    # indicates binary garbage mixed into a text field.
    if not cleaned:
        return None

    original_len = len(token)
    if len(cleaned) < original_len * 0.8:
        logger.debug(
            f"[sanitize_token] Fazla gürültülü adayı eledim yeğenim "
            f"(asıl={original_len}, temiz={len(cleaned)}): {token[:20]!r}"
        )
        return None

    # Minimum length guard (5 chars — same floor as mini-WL token regex)
    if len(cleaned) < 5:
        return None

    return cleaned


# ---------------------------------------------------------------------------
# Subprocess runner
# ---------------------------------------------------------------------------

def is_tool_available(binary_name: str) -> bool:
    """
    Check whether a binary is present on the system PATH.

    Args:
        binary_name: Executable name (e.g. 'exiftool', 'zsteg').

    Returns:
        True if found, False otherwise.
    """
    return shutil.which(binary_name) is not None


def _signal_process_tree(
    proc: asyncio.subprocess.Process,
    sig: signal.Signals,
) -> None:
    """Signal a subprocess group on POSIX or the direct child elsewhere."""
    if os.name == "posix":
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError):
            pass
        return

    try:
        if sig == signal.SIGTERM:
            proc.terminate()
        else:
            proc.kill()
    except (ProcessLookupError, OSError):
        pass


async def _kill_process_robustly(
    proc: asyncio.subprocess.Process,
    tool_name: str,
) -> None:
    """
    Terminate a subprocess using a SIGTERM → SIGKILL escalation sequence.

    This two-step approach gives well-behaved processes a chance to perform
    cleanup before being forcibly killed. The direct child is always awaited
    after escalation so it cannot remain as a zombie.

    Args:
        proc:      The asyncio subprocess to terminate.
        tool_name: Tool name for log context.
    """
    pid = proc.pid

    # Signal the complete process group. Tools such as binwalk may leave child
    # extractors behind when only the immediate PID is terminated.
    _signal_process_tree(proc, signal.SIGTERM)
    logger.debug(f"[{tool_name}] PID {pid} süreç grubuna SIGTERM gönderildi.")

    # Step 2: Wait briefly for graceful shutdown
    try:
        await asyncio.wait_for(asyncio.shield(proc.wait()), timeout=_KILL_GRACE_SECONDS)
    except asyncio.TimeoutError:
        pass

    # Even when the direct child exited, descendants may still own the group.
    _signal_process_tree(proc, signal.SIGKILL)
    logger.debug(f"[{tool_name}] PID {pid} süreç grubuna SIGKILL gönderildi.")

    # A killed direct child must always be reaped. Shielding prevents a second
    # cancellation from interrupting zombie cleanup.
    await asyncio.shield(proc.wait())


async def _read_stream_bounded(
    stream: asyncio.StreamReader | None,
    retained_limit: int,
    observer: StreamObserver | None = None,
) -> tuple[bytes, bool]:
    """Drain one subprocess stream while retaining only a bounded prefix."""
    if stream is None:
        return b"", False
    retained = bytearray()
    truncated = False
    active_observer = observer
    try:
        while True:
            chunk = await stream.read(PIPE_BUFFER_LIMIT)
            if not chunk:
                break
            if active_observer is not None:
                try:
                    active_observer.feed(chunk)
                except Exception as exc:
                    logger.debug(
                        f"[subprocess] Akış gözlemcisi devre dışı bırakıldı: {exc}"
                    )
                    active_observer = None
            remaining = retained_limit - len(retained)
            if remaining > 0:
                retained.extend(chunk[:remaining])
            if len(chunk) > max(remaining, 0):
                truncated = True
    finally:
        if active_observer is not None:
            try:
                active_observer.finish()
            except Exception as exc:
                logger.debug(
                    f"[subprocess] Akış gözlemcisi tamamlanamadı: {exc}"
                )
    return bytes(retained), truncated


async def _write_stdin(
    stream: asyncio.StreamWriter | None,
    data: bytes | None,
) -> None:
    """Write optional subprocess input and close its pipe safely."""
    if stream is None:
        return
    try:
        if data:
            stream.write(data)
            await stream.drain()
    except (BrokenPipeError, ConnectionResetError):
        pass
    finally:
        stream.close()
        try:
            await stream.wait_closed()
        except (BrokenPipeError, ConnectionResetError):
            pass


def _effective_limit(
    soft: int, hard: int, current: tuple[int, int],
) -> tuple[int, int]:
    """Return requested limits without raising the inherited ones."""
    import resource

    def lower(requested: int, existing: int) -> int:
        if existing == resource.RLIM_INFINITY:
            return requested
        return min(requested, existing)

    new_hard = lower(hard, current[1])
    return min(lower(soft, current[0]), new_hard), new_hard


def _limited_command(cmd: list[str], cwd: Optional[Path]) -> list[str]:
    """Prefix ``cmd`` so the tool starts under the external-tool limits.

    The tool is resolved against Dayı's working directory before spawning,
    also when the limits are disabled, so a relative PATH entry never selects
    a program from the tool's working directory and a missing program still
    raises FileNotFoundError, as for an unwrapped command.
    """
    if os.name != "posix":
        return cmd
    program = cmd[0]
    if "/" in program and not os.path.isabs(program) and cwd is not None:
        program = os.path.join(cwd, program)
    resolved = shutil.which(program)
    if resolved is None:
        raise FileNotFoundError(cmd[0])
    resolved = os.path.abspath(resolved)
    if not EXTERNAL_TOOL_LIMITS_ENABLED:
        return [resolved, *cmd[1:]]
    import resource

    memory = _effective_limit(
        EXTERNAL_TOOL_MEMORY_BYTES, EXTERNAL_TOOL_MEMORY_BYTES,
        resource.getrlimit(resource.RLIMIT_AS),
    )
    cpu = _effective_limit(
        EXTERNAL_TOOL_CPU_SECONDS, EXTERNAL_TOOL_CPU_SECONDS + 1,
        resource.getrlimit(resource.RLIMIT_CPU),
    )
    fsize = _effective_limit(
        EXTERNAL_TOOL_FILE_BYTES, EXTERNAL_TOOL_FILE_BYTES,
        resource.getrlimit(resource.RLIMIT_FSIZE),
    )
    for candidate in _PRLIMIT_CANDIDATES:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return [
                candidate,
                f"--as={memory[0]}:{memory[1]}",
                f"--cpu={cpu[0]}:{cpu[1]}",
                f"--fsize={fsize[0]}:{fsize[1]}",
                "--",
                resolved,
                *cmd[1:],
            ]
    return [
        sys.executable, "-I", "-S", "-c", _LIMIT_WRAPPER,
        *(str(value) for value in (*memory, *cpu, *fsize)),
        resolved,
        *cmd[1:],
    ]


async def async_run_command_bytes(
    cmd: list[str],
    tool_name: str,
    timeout: float = 60.0,
    cwd: Optional[Path] = None,
    stdin_data: Optional[bytes] = None,
    *,
    stdout_limit: int | None = None,
    stderr_limit: int | None = None,
    stdout_observer: StreamObserver | None = None,
    stderr_observer: StreamObserver | None = None,
) -> tuple[int | None, bytes, bytes, float, bool, bool, bool]:
    """
    Execute a subprocess while preserving bounded stdout and stderr bytes.

    Both pipes are continuously drained in small chunks while only a bounded
    prefix is retained, preventing deadlocks and unbounded output growth.

    On timeout, a robust SIGTERM → SIGKILL → wait sequence is used instead
    of a bare kill() call to prevent zombie process accumulation.

    Args:
        cmd:        Command list to execute.
        tool_name:  Human-readable tool name for logging.
        timeout:    Maximum seconds to wait before killing the process.
        cwd:        Optional working directory for the subprocess.
        stdin_data: Optional bytes to pipe into stdin.

    The final booleans report stdout and stderr truncation. Callers handling
    binary protocols must reject truncated records rather than decode a prefix.
    """
    start = time.monotonic()
    stdout_limit = PIPE_OUTPUT_LIMIT if stdout_limit is None else stdout_limit
    stderr_limit = PIPE_OUTPUT_LIMIT if stderr_limit is None else stderr_limit
    timed_out = False
    rc: int | None = None
    raw_stdout = b""
    raw_stderr = b""
    stdout_truncated = False
    stderr_truncated = False

    try:
        proc = await asyncio.create_subprocess_exec(
            *_limited_command(cmd, cwd),
            stdin=(
                asyncio.subprocess.PIPE
                if stdin_data is not None
                else asyncio.subprocess.DEVNULL
            ),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=str(cwd) if cwd else None,
            env=external_tool_environment(),
            limit=PIPE_BUFFER_LIMIT,
            start_new_session=os.name == "posix",
        )

        stdout_task = asyncio.create_task(
            _read_stream_bounded(
                proc.stdout, max(0, stdout_limit), stdout_observer
            )
        )
        stderr_task = asyncio.create_task(
            _read_stream_bounded(
                proc.stderr, max(0, stderr_limit), stderr_observer
            )
        )
        stdin_task = asyncio.create_task(_write_stdin(proc.stdin, stdin_data))

        try:
            await asyncio.wait_for(
                asyncio.shield(proc.wait()),
                timeout=timeout,
            )
            rc = proc.returncode

        except asyncio.TimeoutError:
            timed_out = True
            logger.warning(
                ui_message("tool_process.timeout", tool_name=tool_name, timeout=timeout)
            )
            await _kill_process_robustly(proc, tool_name)
        except asyncio.CancelledError:
            await _kill_process_robustly(proc, tool_name)
            raise
        finally:
            await asyncio.shield(stdin_task)
            raw_stdout, stdout_truncated = await asyncio.shield(stdout_task)
            raw_stderr, stderr_truncated = await asyncio.shield(stderr_task)

    except FileNotFoundError:
        # Defensive guard; should not occur after is_tool_available() check.
        logger.debug(f"[{tool_name}] Çalıştırılacak program PATH üzerinde bulunamadı.")

    elapsed = time.monotonic() - start
    return (
        rc,
        raw_stdout,
        raw_stderr,
        elapsed,
        timed_out,
        stdout_truncated,
        stderr_truncated,
    )


async def async_run_command(
    cmd: list[str],
    tool_name: str,
    timeout: float = 60.0,
    cwd: Optional[Path] = None,
    stdin_data: Optional[bytes] = None,
    *,
    stdout_observer: StreamObserver | None = None,
    stderr_observer: StreamObserver | None = None,
    limits: list[AnalysisLimit] | None = None,
) -> tuple[int | None, str, str, float, bool]:
    """Run a subprocess and decode its bounded diagnostic text as UTF-8.

    With ``limits``, each stream that exceeded the retained-output limit is
    recorded; observers still see the complete stream.
    """
    (
        rc,
        raw_stdout,
        raw_stderr,
        elapsed,
        timed_out,
        stdout_truncated,
        stderr_truncated,
    ) = await async_run_command_bytes(
        cmd,
        tool_name,
        timeout=timeout,
        cwd=cwd,
        stdin_data=stdin_data,
        stdout_observer=stdout_observer,
        stderr_observer=stderr_observer,
    )
    stdout = raw_stdout.decode("utf-8", errors="replace")
    stderr = raw_stderr.decode("utf-8", errors="replace")
    if stdout_truncated:
        stdout += f"\n... [subprocess stdout truncated at {PIPE_OUTPUT_LIMIT} bytes] ..."
        record_analysis_limit(limits, AnalysisLimit(
            "subprocess_stdout", "subprocess_output_limit", "partial",
            PIPE_OUTPUT_LIMIT, "bytes",
        ))
    if stderr_truncated:
        stderr += f"\n... [subprocess stderr truncated at {PIPE_OUTPUT_LIMIT} bytes] ..."
        record_analysis_limit(limits, AnalysisLimit(
            "subprocess_stderr", "subprocess_output_limit", "partial",
            PIPE_OUTPUT_LIMIT, "bytes",
        ))
    return rc, stdout, stderr, elapsed, timed_out


# ---------------------------------------------------------------------------
# Memory-efficient wordlist streaming
# ---------------------------------------------------------------------------

def iter_wordlist_lines(wordlist_path: Path, limit: int = 0) -> Iterator[str]:
    """
    Memory-efficient streaming line iterator over a wordlist file.

    Reads one line at a time — never loads the entire file into RAM.
    Critical for large wordlists like rockyou.txt (~134 MB).

    Args:
        wordlist_path: Path to the plaintext wordlist file.
        limit:         Maximum number of lines to yield. 0 = unlimited.

    Yields:
        Stripped, non-empty password strings.
    """
    count = 0
    try:
        opener = gzip.open if wordlist_path.suffix.lower() == ".gz" else open
        with opener(
            wordlist_path,
            mode="rt",
            encoding="utf-8",
            errors="replace",
        ) as fh:
            while True:
                raw_line = fh.readline(MAX_WORDLIST_LINE_CHARS + 1)
                if not raw_line:
                    break
                if len(raw_line) > MAX_WORDLIST_LINE_CHARS and not raw_line.endswith(("\n", "\r")):
                    while raw_line and not raw_line.endswith(("\n", "\r")):
                        raw_line = fh.readline(MAX_WORDLIST_LINE_CHARS + 1)
                    continue
                word = raw_line.rstrip("\n\r")
                if not word:
                    continue
                yield word
                count += 1
                if limit and count >= limit:
                    break
    except OSError as exc:
        logger.error(ui_message("wordlist.read_failed", wordlist_path=wordlist_path, exc=exc))


# ---------------------------------------------------------------------------
# ToolResult factory helpers
# ---------------------------------------------------------------------------

def make_skipped_result(tool_name: str, reason: str, cmd: list[str] | None = None) -> ToolResult:
    """
    Construct a ToolResult representing a skipped tool run.

    Args:
        tool_name: Name of the tool that was skipped.
        reason:    Human-readable explanation for the skip.
        cmd:       The command that would have been run.

    Returns:
        A ToolResult with skipped=True.
    """
    return ToolResult(
        tool_name=tool_name,
        command=cmd or [],
        return_code=None,
        stdout="",
        stderr="",
        flags_found=[],
        elapsed_seconds=0.0,
        skipped=True,
        skip_reason=reason,
    )
