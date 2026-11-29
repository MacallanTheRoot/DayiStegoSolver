"""Bounded properties over synthetic inputs for stable parsing contracts."""

import base64
import json
import re
from dataclasses import asdict
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory

import pytest

from dayi import scanner
from dayi.filetype import FILETYPE_HEADER_BYTES, FileFormat, detect_format
from dayi.reporter import ScanReport, ToolResult, write_json_report
from dayi.runner import _decode_hex_ascii
from dayi.tools._base import sanitize_token
from dayi.tools.zip_cracker import UnsafeArchiveError, _safe_member_path
from tests.test_streaming_scan import small_limits

hypothesis = pytest.importorskip("hypothesis")
st = hypothesis.strategies
given = hypothesis.given
bounded = hypothesis.settings(
    max_examples=60, derandomize=True, database=None, deadline=250, print_blob=True
)


@bounded
@given(
    st.sampled_from([
        (b"\x89PNG\r\n\x1a\n", FileFormat.PNG),
        (b"BM", FileFormat.BMP),
        (b"GIF89a", FileFormat.GIF),
        (b"RIFF\x00\x00\x00\x00WEBP", FileFormat.WEBP),
        (b"RIFF\x00\x00\x00\x00WAVE", FileFormat.WAV),
        (b"PK\x03\x04", FileFormat.ZIP),
        (b"PK\x05\x06", FileFormat.ZIP),
        (b"%PDF-", FileFormat.PDF),
        (b"\n\r\r\n{\\rtf", FileFormat.PCAPNG),
        (b" \t{\\RtF", FileFormat.RTF),
    ]),
    st.binary(max_size=80),
)
def test_known_signature_is_independent_of_suffix(case, suffix):
    header, expected = case
    data = header + suffix
    assert detect_format(data) is expected
    assert detect_format(bytearray(data)) is expected
    assert detect_format(memoryview(data)) is expected


@bounded
@given(
    st.one_of(
        st.just(b" " * FILETYPE_HEADER_BYTES),
        st.binary(min_size=FILETYPE_HEADER_BYTES, max_size=FILETYPE_HEADER_BYTES),
    ),
    st.one_of(st.just(b"{\\rtf"), st.binary(min_size=2, max_size=80)),
)
def test_detection_ignores_bytes_after_the_header_bound(header, tail):
    data = header + tail + b"\x00"
    data = data[:len(data) - len(data) % 2]
    expected = detect_format(header)
    assert detect_format(data) is expected
    assert detect_format(memoryview(data).cast("H")) is expected


@bounded
@given(st.text(max_size=128))
def test_sanitizer_is_bounded_and_idempotent(token):
    cleaned = sanitize_token(token)
    if "\x00" in token:
        assert cleaned is None
    if cleaned is not None:
        assert 5 <= len(cleaned) <= len(token)
        assert all(" " <= char <= "~" for char in cleaned)
        assert sanitize_token(cleaned) == cleaned


@bounded
@given(st.binary(max_size=128))
def test_decoders_accept_only_bounded_printable_text(data):
    hex_text = _decode_hex_ascii(data.hex())
    base64_text = scanner.decode_base64_text(base64.b64encode(data).decode("ascii"))
    if hex_text is not None:
        assert hex_text.encode("ascii") == data
        assert hex_text.strip() and all(" " <= char <= "~" for char in hex_text)
    if base64_text is not None:
        assert base64_text.encode("utf-8") == data
        assert all(char.isprintable() or char in "\r\n\t" for char in base64_text)


@bounded
@given(st.text(alphabet="azAZ09 -ıö日本", min_size=20, max_size=64))
def test_canonical_encodings_round_trip_printable_text(text):
    text = "Dayi " + text
    encoded = base64.b64encode(text.encode("utf-8")).decode("ascii")
    assert scanner.decode_base64_text(encoded) == text
    assert scanner.decode_base64_text(encoded.rstrip("=")) == text
    ascii_text = text.encode("ascii", errors="replace")
    assert _decode_hex_ascii(ascii_text.hex().upper()) == ascii_text.decode("ascii")


@bounded
@given(st.text(alphabet="AZaz09 _-{}.", min_size=1, max_size=40))
def test_literal_flag_patterns_match_literals(text):
    pattern = scanner.compile_pattern(re.escape(text))
    assert pattern is not None
    assert scanner.scan_text(text, pattern) == [text]


@bounded
@given(
    st.text(alphabet="AZaz09 -", max_size=32),
    st.sampled_from(["(", "[", "\\", "\\x", "(?P<"]),
)
def test_malformed_literal_suffix_is_rejected(prefix, suffix):
    assert scanner.compile_pattern(re.escape(prefix) + suffix) is None


@bounded
@given(
    st.lists(
        st.sampled_from([b"CTF{", b"FLAG{", b"}", b" ", b"word_", b"\x00",
                         b"\xff", b"\xc4", b"\x9f", "日本".encode(), b"x" * 33]),
        max_size=24,
    ),
    st.integers(min_value=1, max_value=57),
)
def test_builtin_stream_matches_whole_text(tokens, chunk_size):
    data = b" ".join([b"FLAG{known}", b"".join(tokens), b"FLAG{known}", b"CTF{end}"])
    pattern = scanner.get_builtin_flag_pattern()
    expected = list(dict.fromkeys(
        match.group() for match in pattern.finditer(data.decode("utf-8", errors="replace"))
    ))
    with TemporaryDirectory() as directory:
        sample = Path(directory) / "sample.bin"
        sample.write_bytes(data)
        limits = []
        with small_limits(chunk=chunk_size):
            assert scanner.scan_file(sample, pattern, limits=limits, stream=True) == expected
        assert not limits


components = st.lists(st.text(alphabet="ab012_-", min_size=1, max_size=12), min_size=1, max_size=6)


@bounded
@given(components, st.sampled_from(["/", "\\"]))
def test_archive_members_preserve_safe_components(parts, separator):
    member = _safe_member_path(separator.join(parts))
    assert member == PurePosixPath(*parts)
    assert not member.is_absolute()


@bounded
@given(
    components,
    st.sampled_from(["absolute", "parent", "drive", "nul"]),
    st.sampled_from(["/", "\\"]),
)
def test_archive_members_reject_non_relative_components(parts, kind, separator):
    name = separator.join(parts)
    unsafe = {
        "absolute": separator + name,
        "parent": parts[0] + separator + ".." + separator + name,
        "drive": "T:" + name,
        "nul": name + "\x00",
    }
    with pytest.raises(UnsafeArchiveError):
        _safe_member_path(unsafe[kind])


@bounded
@given(st.lists(st.tuples(
    st.integers(min_value=0, max_value=7),
    st.integers(min_value=1, max_value=12),
    st.one_of(st.none(), st.integers(min_value=11, max_value=20)),
), min_size=1, max_size=40))
def test_analysis_limits_keep_counts_order_and_serialization(events):
    recorded = []
    counts = {}
    observations = {}
    for group, count, observed in events:
        source = f"generated-{group}"
        counts[source] = counts.get(source, 0) + count
        observations.setdefault(source, set()).add(observed)
        scanner.record_analysis_limit(recorded, scanner.AnalysisLimit(
            source, "fixture_cap", "partial", 10, "bytes", observed, count
        ))
    assert [event.source for event in recorded] == list(counts)
    for event in recorded:
        values = observations[event.source]
        assert event.count == counts[event.source]
        assert event.observed == (next(iter(values)) if len(values) == 1 else None)
    tool = ToolResult("fixture", [], 0, "", "", [], 0.0, analysis_limits=recorded)
    report = ScanReport("fixture.bin", "FLAG", None, "start", "finish", [], [tool])
    with TemporaryDirectory() as directory:
        path = Path(directory) / "report.json"
        write_json_report(report, path)
        payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["analysis_limits"] == [
        {"tool": "fixture", **asdict(event)}
        for event in sorted(recorded, key=lambda item: item.source)
    ]
