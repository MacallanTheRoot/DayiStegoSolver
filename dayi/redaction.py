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
from typing import Any, Callable, Iterable, Iterator, cast

from dayi.document.model import DocumentFinding
from dayi.image_analysis import OCRFinding, QRFinding
from dayi.provenance import ArtifactParent, ArtifactProvenance
from dayi.reporter import FlagEvidence, ScanReport, ToolResult
from dayi.scanner import AnalysisLimit, ArtifactFinding

__all__ = ["REDACTED", "redact_report"]

REDACTED = "[REDACTED]"

# URL text starts at a scheme and runs to whitespace, "<", ">" or '"'. It
# may hold apostrophes (RFC 3986), several URLs and URLs inside other URLs,
# so ``_url_spans`` masks conservatively instead of finding exact ends.
_SCHEME = re.compile(r"\b[a-z][a-z0-9+.-]{0,31}://", re.IGNORECASE)
_URL_RUN = re.compile(r"[^\s<>\"]*")
_AUTHORITY_END = re.compile(r"[/?#]")
_QUERY_START = re.compile(r"[?#]")
# Closing punctuation at the end of URL text that stays visible.
_TRAILING = "')},;."
# A valid authority without user info: host or bracketed IP, optional port.
_HOST_PORT = re.compile(r"(?:\[[0-9A-Fa-f:.]*\]|[^:\[\]]*)(?::\d*)?")
# Appended by ``async_run_command`` when it cuts a stream at its byte limit.
_OUTPUT_CUT = re.compile(r"\n\.\.\. \[subprocess (?:stdout|stderr) truncated at \d+ bytes\] \.\.\.")
# Same key names as the scanner's credential artifacts, without its length
# cap. The value is read by ``_credential_spans``: a bare value up to
# whitespace, "," or ";", or a quoted value up to its closing quote on the
# same line, where a backslash-escaped quote is part of the value.
# Spacing around the separator is any whitespace except a line break
# (the characters ``str.splitlines`` splits on).
_SAME_LINE_SPACE = r"[^\S\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029]*"
_CREDENTIAL_KEY = re.compile(
    rf"\b(?:password|passwd|pwd|secret|api[_-]?key|key){_SAME_LINE_SPACE}[:=]{_SAME_LINE_SPACE}",
    re.IGNORECASE,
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
                masked = _mask_credential(current, self.mask_secrets)
            elif key in _CONTENT_FIELDS:
                masked = self.walk(current, "content")
            elif key in _DATA_FIELDS:
                masked = self.walk(current, "data")
            else:
                masked = self.walk(current)
            object.__setattr__(clone, item.name, masked)
        return clone


def _mask_credential(text: str, mask_secrets: Callable[[str], str]) -> str:
    """Keep the key name of a credential artifact and mask its value."""
    match = _CREDENTIAL_KEY.match(text)
    return mask_secrets(match.group(0)) + REDACTED if match else REDACTED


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


def _url_spans(text: str) -> Iterator[tuple[int, int]]:
    """Yield the sensitive parts of URL text, in order, in linear time.

    For every scheme before the first ``?`` or ``#`` in a run of URL text,
    the user info before an ``@`` is masked. Without an ``@``, the authority
    is masked when it is not a valid host and port (``alice:pa``) or when it
    may have been cut: it reaches the end of the run and the run ends the
    text with ``…`` or a ``:`` part, or runs into the subprocess output-cut
    marker. From the first ``?`` or ``#`` to the end of the run, every query
    value and the fragment are masked, including any URL inside them.
    Closing punctuation at the end of the run stays visible.
    """
    schemes = _SCHEME.finditer(text)
    current = next(schemes, None)
    while current is not None:
        run_end = _run_end(_URL_RUN, text, current.start())
        content_end = run_end
        # At a confirmed output cut, trailing punctuation may belong to the
        # cut value, so it is masked too.
        if not _OUTPUT_CUT.match(text, run_end):
            while content_end > current.end() and text[content_end - 1] in _TRAILING:
                content_end -= 1
        query = -1
        while current is not None and current.start() < run_end:
            following = next(schemes, None)
            if query == -1:
                host = current.end()
                limit = run_end
                if following is not None and following.start() < run_end:
                    limit = following.start()
                    if text[limit - 1] in ",;'":
                        limit -= 1
                stop = _AUTHORITY_END.search(text, host, limit)
                authority_end = stop.start() if stop is not None else limit
                yield from _authority_spans(text, host, authority_end, run_end, content_end)
                if stop is not None:
                    found = _QUERY_START.search(text, authority_end, limit)
                    if found is not None:
                        query = found.start()
            current = following
        if query != -1:
            yield from _query_spans(text, query, content_end)


def _authority_spans(
    text: str, host: int, end: int, run_end: int, content_end: int,
) -> Iterator[tuple[int, int]]:
    at = text.rfind("@", host, end)
    if at != -1:
        if at > host:
            yield host, at
        return
    cut = False
    if end == run_end:
        end = max(host, content_end)
        bracket = text.rfind("]", host, end)
        cut = bool(_OUTPUT_CUT.match(text, run_end)) or (
            run_end == len(text)
            and (text.endswith("…", host, end) or text.find(":", max(host, bracket), end) != -1)
        )
    if end > host and (cut or not _HOST_PORT.fullmatch(text, host, end)):
        yield host, end


def _query_spans(text: str, start: int, end: int) -> Iterator[tuple[int, int]]:
    fragment = start if text[start] == "#" else text.find("#", start, end)
    if text[start] == "?":
        main_end = fragment if fragment != -1 else end
        position = start + 1
        while position <= main_end:
            ampersand = text.find("&", position, main_end)
            part_end = ampersand if ampersand != -1 else main_end
            equals = text.find("=", position, part_end)
            value_start = equals + 1 if equals != -1 else position
            if part_end > value_start:
                yield value_start, part_end
            if ampersand == -1:
                break
            position = ampersand + 1
    if fragment != -1 and fragment + 1 < end:
        yield fragment + 1, end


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
