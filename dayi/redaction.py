"""Opt-in masking of secrets in TXT and JSON reports (``--redact``).

``redact_report`` returns a masked copy of a report; the original and every
object it holds are left unchanged, so other outputs keep the real values.

- Flag fields are never masked.
- Configured secret values (any nonempty length) are masked in report data:
  tool output, finding text, sources, file and workspace paths, and the
  flag pattern. Schema keys and structural values (statuses, confidence,
  reason codes, tool and plugin names, hashes, versions, times) are kept.
- Tool output and finding text also have credential values (``password=``,
  ``secret:``, ``api_key=`` ...) and URL user info, query values and
  fragments masked. A credential artifact keeps only its key name.
"""
from __future__ import annotations

import copy
import dataclasses
import heapq
import io
import re
from typing import Any, Iterable, Iterator, cast

from dayi.document.model import DocumentFinding
from dayi.image_analysis import OCRFinding, QRFinding
from dayi.provenance import ArtifactParent, ArtifactProvenance
from dayi.reporter import FlagEvidence, ScanReport, ToolResult
from dayi.scanner import AnalysisLimit, ArtifactFinding

__all__ = ["REDACTED", "redact_report"]

REDACTED = "[REDACTED]"

# A URL starts at a scheme and runs to whitespace, "<", ">" or '"'; it may
# contain apostrophes (RFC 3986). It ends earlier before ",", ";" or "'"
# directly followed by another scheme, so adjacent URLs stay separate.
# ``_url_bounds`` combines these patterns in one linear pass.
_SCHEME = re.compile(r"\b[a-z][a-z0-9+.-]{0,31}://", re.IGNORECASE)
_URL_RUN = re.compile(r"[^\s<>\"]*")
_NEXT_URL = re.compile(r"[,;'](?=[a-z][a-z0-9+.-]{0,31}://)", re.IGNORECASE)
# The closing quote of a URL quoted with an apostrophe: one followed by a
# separator, another apostrophe or the end of the match.
_CLOSING_QUOTE = re.compile(r"'(?=[,;)\]}']|$)")
# A valid authority without user info: host or bracketed IP, optional port.
_HOST_PORT = re.compile(r"(?:\[[0-9A-Fa-f:.]*\]|[^:\[\]]*)(?::\d*)?")
# Characters that can continue cut user info after the URL pattern stops.
_USERINFO_TAIL = re.compile(r"[^\s<>\"/?#@]*")
# Appended by ``async_run_command`` when it cuts a stream at its byte limit.
_OUTPUT_CUT = re.compile(r"\n\.\.\. \[subprocess (?:stdout|stderr) truncated at \d+ bytes\] \.\.\.")
# Same key names as the scanner's credential artifacts, without its length
# cap. The value is read by ``_credential_spans``: a bare value up to
# whitespace, "," or ";", or a quoted value up to its closing quote on the
# same line, where a backslash-escaped quote is part of the value.
_CREDENTIAL_KEY = re.compile(
    r"\b(?:password|passwd|pwd|secret|api[_-]?key|key)\s*[:=]\s*", re.IGNORECASE,
)
_BARE_VALUE = re.compile(r"[^\s,;]*")
_QUOTED_RUN = {'"': re.compile(r'[^"\\\r\n]*'), "'": re.compile(r"[^'\\\r\n]*")}

# Fields that hold flags, kept as they are.
_FLAG_FIELDS = frozenset({
    (ScanReport, "all_flags"),
    (ToolResult, "flags_found"),
    (DocumentFinding, "flags_found"),
    (OCRFinding, "flags_found"),
    (OCRFinding, "flag_decoder_chains"),
    (OCRFinding, "variant_flag_decoder_chains"),
    (QRFinding, "flags_found"),
})
# Dicts whose keys are sources or file names and whose values are flag lists.
_FLAG_VALUE_DICTS = frozenset({(ToolResult, "extracted_flags"), (ToolResult, "stream_flags")})
# Names and paths: only configured secret values are masked here.
_DATA_FIELDS = frozenset({
    (ScanReport, "target_file"),
    (ScanReport, "flag_pattern"),
    (ScanReport, "wordlist"),
    (ScanReport, "retained_workspace"),
    (ToolResult, "extracted_dir"),
    (ArtifactFinding, "source"),
    (DocumentFinding, "source_member"),
    (OCRFinding, "source"),
    (QRFinding, "source"),
    (AnalysisLimit, "source"),
    (FlagEvidence, "source"),
    (ArtifactProvenance, "path"),
    (ArtifactParent, "path"),
})
# Text taken from the analysed file or tool output.
_CONTENT_FIELDS = frozenset({
    (ToolResult, "command"),
    (ToolResult, "stdout"),
    (ToolResult, "stderr"),
    (ToolResult, "skip_reason"),
    (ArtifactFinding, "preview"),
    (ArtifactFinding, "decoded_preview"),
    (DocumentFinding, "value"),
    (DocumentFinding, "preview"),
    (DocumentFinding, "evidence"),
    (DocumentFinding, "related_artifact"),
    (OCRFinding, "text"),
    (OCRFinding, "sanitized_text"),
    (OCRFinding, "evidence"),
    (QRFinding, "payload_text"),
    (QRFinding, "payload_bytes_preview"),
    (QRFinding, "recursive_artifact"),
})


def redact_report(report: ScanReport, configured_secrets: Iterable[str] = ()) -> ScanReport:
    """Return a copy of ``report`` with secrets masked; ``report`` is not changed."""
    # Integrations strip configured values; empty ones are not configured.
    secrets = tuple({value.strip() for value in configured_secrets if value and value.strip()})
    return _Redactor(secrets).walk(report)


class _Redactor:
    def __init__(self, secrets: tuple[str, ...]) -> None:
        self.secrets = secrets
        # (tool, original source) -> masked label, reused for flag evidence.
        self.labels: dict[tuple[str, str], str] = {}

    def mask_secrets(self, text: str) -> str:
        return _replace_spans(text, heapq.merge(*(_occurrences(text, s) for s in self.secrets)))

    def mask_content(self, text: str) -> str:
        # Every span is found on the original text, so masking one value
        # cannot hide a credential key or URL scheme from the other patterns.
        spans = heapq.merge(
            *(_occurrences(text, secret) for secret in self.secrets),
            _url_spans(text),
            _credential_spans(text),
        )
        return _replace_spans(text, spans)

    def walk(self, value: Any, mode: str | None = None) -> Any:
        """Copy ``value``; strings are masked only in ``data``/``content`` mode."""
        if isinstance(value, str):
            if mode == "content":
                return self.mask_content(value)
            return self.mask_secrets(value) if mode == "data" else value
        if type(value) in (list, tuple):
            return type(value)(self.walk(item, mode) for item in value)
        if isinstance(value, dict):
            # Keys are schema keys, flags or tool names: kept.
            return {key: self.walk(item, mode) for key, item in value.items()}
        if dataclasses.is_dataclass(value) and not isinstance(value, type):
            return self._walk_dataclass(value)
        return value

    def _walk_dataclass(self, value: Any) -> Any:
        clone = copy.copy(value)
        cls = type(value)
        credential = isinstance(value, ArtifactFinding) and value.artifact_type == "credential"
        for item in dataclasses.fields(value):
            key = (cls, item.name)
            current = getattr(value, item.name)
            if key in _FLAG_FIELDS:
                masked = copy.copy(current)
            elif key in _FLAG_VALUE_DICTS:
                masked = {}
                for name, flags in current.items():
                    # Masking can make two names equal; keep both entries.
                    base = candidate = self.mask_secrets(name)
                    number = 2
                    while candidate in masked:
                        candidate = f"{base} ({number})"
                        number += 1
                    masked[candidate] = list(flags)
                    self.labels.setdefault((cast(ToolResult, value).tool_name, name), candidate)
            elif isinstance(value, FlagEvidence) and item.name == "source":
                label = self.labels.get((value.tool, current))
                masked = label if label is not None else self.mask_secrets(current)
            elif credential and item.name in ("preview", "decoded_preview") and current is not None:
                masked = _mask_credential(current)
            elif key in _CONTENT_FIELDS:
                masked = self.walk(current, "content")
            elif key in _DATA_FIELDS:
                masked = self.walk(current, "data")
            else:
                masked = self.walk(current)
            object.__setattr__(clone, item.name, masked)
        return clone


def _mask_credential(text: str) -> str:
    """Keep the key name of a credential artifact and mask its value."""
    match = _CREDENTIAL_KEY.match(text)
    return match.group(0) + REDACTED if match else REDACTED


def _run_end(pattern: re.Pattern[str], text: str, start: int) -> int:
    """End of a ``[...]*`` run at ``start``; such a pattern always matches."""
    match = pattern.match(text, start)
    return match.end() if match else start


def _credential_spans(text: str) -> Iterator[tuple[int, int]]:
    """Yield the value of each credential key, in order, in linear time."""
    scan_from = 0
    while (key := _CREDENTIAL_KEY.search(text, scan_from)) is not None:
        start = stop = key.end()
        quote = text[start:start + 1]
        if quote in _QUOTED_RUN:
            stop = start + 1
            while True:
                stop = _run_end(_QUOTED_RUN[quote], text, stop)
                if text.startswith("\\", stop) and text[stop + 1:stop + 2] not in ("", "\r", "\n"):
                    stop += 2
                    continue
                if text.startswith(quote, stop):
                    stop += 1
                break
        else:
            stop = _run_end(_BARE_VALUE, text, start)
        if stop > start:
            yield start, stop
        scan_from = max(stop, key.end())


def _occurrences(text: str, secret: str) -> Iterator[tuple[int, int]]:
    """Yield every occurrence of ``secret``, overlapping ones included, in order."""
    start = text.find(secret)
    while start != -1:
        yield start, start + len(secret)
        start = text.find(secret, start + 1)


def _url_bounds(text: str) -> Iterator[tuple[int, int]]:
    """Yield the start and end of each URL, in order, in linear time.

    Each pattern runs once over the text: the end of a whitespace-free run is
    reused by every scheme inside it, and boundaries are read in order. A URL
    quoted with an apostrophe ends at its closing quote; scanning resumes
    there, so text after the quote is searched for further URLs.
    """
    boundaries = _NEXT_URL.finditer(text)
    boundary = next(boundaries, None)
    run_end = scan_from = 0
    for scheme in _SCHEME.finditer(text):
        offset = scheme.start()
        if offset < scan_from:
            continue
        if offset >= run_end:
            run_end = _run_end(_URL_RUN, text, offset)
        while boundary is not None and boundary.start() <= offset:
            boundary = next(boundaries, None)
        end = run_end
        if boundary is not None and boundary.start() < end:
            end = boundary.start()
        if offset and text[offset - 1] == "'":
            closing = _CLOSING_QUOTE.search(text, offset, end)
            if closing is not None:
                end = closing.start()
        scan_from = end
        yield offset, end


def _url_spans(text: str) -> Iterator[tuple[int, int]]:
    """Yield the user info, query values and fragment of each URL, in order.

    Without an ``@``, the authority is masked when it is not a valid host
    and port (``alice:pa``), or when it may have been cut: it ends a text
    shortened with ``…``, runs into the subprocess output-cut marker, or
    ends the text with a ``:`` part. Some finding text is shortened without
    a marker, so ``alice:123456`` at the end may be user info, not a port.
    The masked span extends over characters the URL pattern stops at, such
    as an apostrophe.
    """
    for offset, end in _url_bounds(text):
        url = text[offset:end]
        host = url.index("://") + 3
        fragment = url.find("#", host)
        main_end = fragment if fragment != -1 else len(url)
        query = url.find("?", host, main_end)
        authority_end = url.find("/", host, query if query != -1 else main_end)
        if authority_end == -1:
            authority_end = query if query != -1 else main_end
        at = url.rfind("@", host, authority_end)
        if at > host:
            yield offset + host, offset + at
        elif at == -1 and authority_end == len(url) > host:
            tail_end = _run_end(_USERINFO_TAIL, text, end)
            authority = text[offset + host:tail_end]
            at_end = tail_end == len(text)
            cut = (
                (at_end and (authority.endswith("…") or ":" in authority.rpartition("]")[2]))
                or _OUTPUT_CUT.match(text, tail_end)
            )
            if cut or not _HOST_PORT.fullmatch(authority):
                yield offset + host, tail_end
        elif at == -1 and not _HOST_PORT.fullmatch(url, host, authority_end):
            yield offset + host, offset + authority_end
        if query != -1:
            position = query + 1
            while position <= main_end:
                ampersand = url.find("&", position, main_end)
                part_end = ampersand if ampersand != -1 else main_end
                equals = url.find("=", position, part_end)
                value_start = equals + 1 if equals != -1 else position
                if part_end > value_start:
                    yield offset + value_start, offset + part_end
                if ampersand == -1:
                    break
                position = ampersand + 1
        if fragment != -1 and fragment + 1 < len(url):
            yield offset + fragment + 1, offset + len(url)


def _replace_spans(text: str, spans: Iterable[tuple[int, int]]) -> str:
    """Replace sorted, possibly overlapping spans, one ``REDACTED`` per merged run.

    Spans are consumed as a stream, so memory stays bounded by the output.
    """
    output: io.StringIO | None = None
    position = 0
    current: tuple[int, int] | None = None
    for start, stop in spans:
        if current is not None and start <= current[1]:
            current = (current[0], max(current[1], stop))
            continue
        if current is not None:
            output = output or io.StringIO()
            output.write(text[position:current[0]])
            output.write(REDACTED)
            position = current[1]
        current = (start, stop)
    if current is None:
        return text
    output = output or io.StringIO()
    output.write(text[position:current[0]])
    output.write(REDACTED)
    output.write(text[current[1]:])
    return output.getvalue()
