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
import re
from typing import Any, Iterable

from dayi.document.model import DocumentFinding
from dayi.image_analysis import OCRFinding, QRFinding
from dayi.provenance import ArtifactParent, ArtifactProvenance
from dayi.reporter import FlagEvidence, ScanReport, ToolResult
from dayi.scanner import AnalysisLimit, ArtifactFinding

__all__ = ["REDACTED", "redact_report"]

REDACTED = "[REDACTED]"

_URL = re.compile(r"\b[a-z][a-z0-9+.-]{0,31}://[^\s<>\"']+", re.IGNORECASE)
# Same key names as the scanner's credential artifacts, without its length cap.
_CREDENTIAL = re.compile(
    r"(\b(?:password|passwd|pwd|secret|api[_-]?key|key)\s*[:=]\s*)"
    r"(\"[^\"\r\n]*\"?|'[^'\r\n]*'?|[^\s,;]+)",
    re.IGNORECASE,
)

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

    def mask_secrets(self, text: str) -> str:
        """Replace every occurrence of any secret, merging overlaps into one span."""
        spans: list[tuple[int, int]] = []
        for secret in self.secrets:
            start = text.find(secret)
            while start != -1:
                spans.append((start, start + len(secret)))
                start = text.find(secret, start + 1)
        merged: list[list[int]] = []
        for start, stop in sorted(spans):
            if merged and start <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], stop)
            else:
                merged.append([start, stop])
        parts: list[str] = []
        position = 0
        for start, stop in merged:
            parts += [text[position:start], REDACTED]
            position = stop
        parts.append(text[position:])
        return "".join(parts)

    def mask_content(self, text: str) -> str:
        text = self.mask_secrets(text)
        text = _URL.sub(lambda match: _mask_url(match.group(0)), text)
        return _CREDENTIAL.sub(lambda match: match.group(1) + REDACTED, text)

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
                masked = {self.mask_secrets(name): list(flags) for name, flags in current.items()}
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
    match = _CREDENTIAL.match(text)
    return match.group(1) + REDACTED if match else REDACTED


def _mask_url(url: str) -> str:
    """Mask user info, query values and the fragment; keep scheme, host and path."""
    scheme, _, rest = url.partition("://")
    rest, hash_mark, fragment = rest.partition("#")
    rest, question_mark, query = rest.partition("?")
    authority, slash, path = rest.partition("/")
    if "@" in authority:
        authority = f"{REDACTED}@{authority.rpartition('@')[2]}"
    if question_mark:
        query = "&".join(_mask_parameter(part) for part in query.split("&"))
    if hash_mark and fragment:
        fragment = REDACTED
    return f"{scheme}://{authority}{slash}{path}{question_mark}{query}{hash_mark}{fragment}"


def _mask_parameter(part: str) -> str:
    name, equals, value = part.partition("=")
    if equals:
        return f"{name}={REDACTED}" if value else part
    return REDACTED if part else part
