"""Central, pure file-signature detection on a bounded header.

``detect_format(header)`` inspects at most ``FILETYPE_HEADER_BYTES`` leading
bytes and returns the first matching entry of ``SIGNATURES``. It never reads
files, never consults filenames or MIME types and never extracts containers.

A match means only that the leading bytes carry a known signature. It does
not validate the rest of the file: a header that starts with ``PK\\x03\\x04``
is reported as ZIP even if the archive is truncated or corrupt.

Scope and precedence:

* Every signature is anchored at a fixed offset (offset 0, plus the RIFF form
  type at offset 8). Except for RTF, the fixed signatures are mutually
  exclusive, so their order in ``SIGNATURES`` does not change any result.
* RTF is matched leniently, as ``document/detect.py`` does: leading ASCII
  whitespace is skipped and the comparison ignores case, inside the 16-byte
  header only. Because the PCAPNG magic (``0A 0D 0D 0A``) is itself
  whitespace, ``\\n\\r\\r\\n{\\rtf`` matches both; RTF is therefore last and
  the fixed-offset PCAPNG signature wins.
* RIFF containers are classified by their form type: ``WAVE`` -> WAV,
  ``WEBP`` -> WEBP; any other form type is UNKNOWN.
* OOXML, OpenDocument and other ZIP-based documents are reported as ZIP.
  Telling them apart needs bounded container inspection, which stays in
  ``dayi.document.detect``.
* Short signatures (``BM``, ``MZ``, ``#!``, PNM ``P1``-``P6`` plus
  whitespace, GZIP and zlib headers) are weak and can occur at the start of
  unrelated data, including plain text such as ``b"P2 meeting notes"``;
  callers decide how much to trust them. Text classification is not part of
  this module.
* The table is stricter than some existing callers: the PCAP carver accepts
  a 4-byte PNG prefix (here all 8 bytes are required), text_stego treats any
  leading ``0x78`` byte as zlib (here only ``78 01``, ``78 9C``, ``78 DA``),
  and rtf.py/openxml.py strip leading whitespace over the whole data (here
  only within the 16-byte header).
* The bound is in bytes: inputs are viewed as unsigned bytes before slicing,
  so a multi-byte ``memoryview`` is still limited to 16 bytes. Inputs must
  be contiguous bytes-like objects; other objects raise ``TypeError``.

Callers map these formats to their own labels and subsets (``get_file_type``,
extraction evidence, image, document, Office, PDF and PCAP gates, embedded
content kinds) and keep any stricter rule they had, such as ZIP needing
``PK\\x03\\x04``. Checks with different semantics keep their own code: the
PCAP payload carver, the QR and text decoders' compression triggers, parser
signature checks, and RTF detection over whole documents.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

# Longest fixed signature is 12 bytes (RIFF form type); the 16-byte bound
# matches the header read by document/detect.py and image_analysis.py.
FILETYPE_HEADER_BYTES: int = 16


class FileFormat(str, Enum):
    """Format named by a recognized signature."""

    JPEG = "JPEG"
    PNG = "PNG"
    BMP = "BMP"
    GIF = "GIF"
    TIFF = "TIFF"
    WEBP = "WEBP"
    PNM = "PNM"
    WAV = "WAV"
    ZIP = "ZIP"
    PDF = "PDF"
    OLE = "OLE"
    RTF = "RTF"
    GZIP = "GZIP"
    ZLIB = "ZLIB"
    RAR = "RAR"
    SEVEN_ZIP = "7ZIP"
    PCAP = "PCAP"
    PCAPNG = "PCAPNG"
    MZ_EXECUTABLE = "MZ_EXECUTABLE"
    ELF = "ELF"
    SHEBANG_SCRIPT = "SHEBANG_SCRIPT"
    UNKNOWN = "UNKNOWN"


def _bounded(header: bytes | bytearray | memoryview) -> bytes:
    """Return at most ``FILETYPE_HEADER_BYTES`` leading bytes as ``bytes``."""
    return bytes(memoryview(header).cast("B")[:FILETYPE_HEADER_BYTES])


@dataclass(frozen=True)
class Signature:
    """All ``fields`` must match; each field is (offset, accepted values)."""

    format: FileFormat
    fields: tuple[tuple[int, tuple[bytes, ...]], ...]
    lenient: bool = False

    def matches(self, header: bytes | bytearray | memoryview) -> bool:
        data = _bounded(header)
        if self.lenient:
            data = data.lstrip().lower()
        return all(
            any(data.startswith(value, offset) for value in values)
            for offset, values in self.fields
        )


def _at0(*values: bytes) -> tuple[tuple[int, tuple[bytes, ...]], ...]:
    return ((0, values),)


SIGNATURES: tuple[Signature, ...] = (
    Signature(FileFormat.JPEG, _at0(b"\xff\xd8\xff")),
    Signature(FileFormat.PNG, _at0(b"\x89PNG\r\n\x1a\n")),
    Signature(FileFormat.BMP, _at0(b"BM")),
    Signature(FileFormat.GIF, _at0(b"GIF87a", b"GIF89a")),
    Signature(FileFormat.TIFF, _at0(b"II*\x00", b"MM\x00*")),
    Signature(FileFormat.WEBP, ((0, (b"RIFF",)), (8, (b"WEBP",)))),
    Signature(FileFormat.WAV, ((0, (b"RIFF",)), (8, (b"WAVE",)))),
    Signature(
        FileFormat.PNM,
        (
            (0, (b"P1", b"P2", b"P3", b"P4", b"P5", b"P6")),
            (2, (b" ", b"\t", b"\r", b"\n")),
        ),
    ),
    # Local file header, empty-archive end record, spanned-archive marker.
    Signature(FileFormat.ZIP, _at0(b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")),
    Signature(FileFormat.PDF, _at0(b"%PDF-")),
    Signature(FileFormat.OLE, _at0(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")),
    Signature(FileFormat.GZIP, _at0(b"\x1f\x8b")),
    Signature(FileFormat.ZLIB, _at0(b"x\x01", b"x\x9c", b"x\xda")),
    # Six-byte prefix shared by RAR 4.x and RAR 5.x.
    Signature(FileFormat.RAR, _at0(b"Rar!\x1a\x07")),
    Signature(FileFormat.SEVEN_ZIP, _at0(b"7z\xbc\xaf\x27\x1c")),
    # Micro- and nanosecond captures in both byte orders.
    Signature(
        FileFormat.PCAP,
        _at0(b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"),
    ),
    Signature(FileFormat.PCAPNG, _at0(b"\x0a\x0d\x0d\x0a")),
    Signature(FileFormat.MZ_EXECUTABLE, _at0(b"MZ")),
    Signature(FileFormat.ELF, _at0(b"\x7fELF")),
    Signature(FileFormat.SHEBANG_SCRIPT, _at0(b"#!")),
    # Lenient match; must stay last (see module docstring).
    Signature(FileFormat.RTF, _at0(b"{\\rtf"), lenient=True),
)

_SIGNATURES_BY_FORMAT: dict[FileFormat, Signature] = {
    signature.format: signature for signature in SIGNATURES
}


def signature_for(file_format: FileFormat) -> Signature:
    """Return the table entry for one format; ``KeyError`` for ``UNKNOWN``.

    For callers that must test signatures in their own order, for example
    RTF before PCAPNG in ``document/detect.py``.
    """
    return _SIGNATURES_BY_FORMAT[file_format]


def detect_format(header: bytes | bytearray | memoryview) -> FileFormat:
    """Classify the leading bytes; return ``FileFormat.UNKNOWN`` if none match."""
    data = _bounded(header)
    for signature in SIGNATURES:
        if signature.matches(data):
            return signature.format
    return FileFormat.UNKNOWN
