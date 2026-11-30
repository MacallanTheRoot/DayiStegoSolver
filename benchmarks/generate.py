#!/usr/bin/env python3
"""Materialize the synthetic corpus or verify fresh native samples."""
from __future__ import annotations

import argparse
from array import array
from dataclasses import dataclass
from hashlib import sha256
from importlib.metadata import PackageNotFoundError, version
from io import BytesIO
import json
import os
from pathlib import Path
import random
import shutil
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import wave
from zipfile import ZIP_STORED, ZipFile, ZipInfo
import zlib


NATIVE_DIR = Path(__file__).resolve().with_name("native")
GENERATOR_VERSION = "1.0.0"
PASSPHRASE = "dayi-benchmark-test-only"
NOTE = "An original synthetic observation."
ZIP_DATE = (2000, 1, 1, 0, 0, 0)
ZIP_TIMESTAMP = 946684800
MAX_FILE = 64 * 1024
MAX_CORPUS = 256 * 1024
NATIVE_TIMEOUT = 5
WORD_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"

@dataclass(frozen=True)
class NativePin:
    size: int
    sha256: str
    tool_version: str
    cover_sha256: str | None = None


# Authoring tool versions describe the committed inputs. Fresh checks may use
# other compatible native versions and do not compare output hashes.
STEGHIDE_VERSION = "Steghide 0.6.0 (Debian 0.5.1+git20240220-2)"
NATIVE_PINS = {
    "steghide-jpeg": NativePin(
        7108, "29823e4ad2ad9dc5d24f2ffd7f59ee71dd24265c591f15f89c6441c815050eff", STEGHIDE_VERSION,
        "834a61b6ead94fece06b676df3499f5b938a2d9b9414e4252a400c767c11fdde",
    ),
    "steghide-wav": NativePin(
        4140, "2398b800a00fb162d09144f3c6497e2774e18be6e69a0711442284aa9e31fa9e", STEGHIDE_VERSION,
        "e26932ea36c6ac6ca2c2defebc77b48516086f5c6ef09d4d34f9f0cf7f085cb2",
    ),
    "zip-password": NativePin(
        174, "09a9e982ef4a12502f6c08d895d853d1e01571ee08c8647ea5e12b445eb84c1f",
        "Info-ZIP Zip 3.0 (Debian 3.0-16)",
    ),
}


@dataclass(frozen=True)
class Technique:
    name: str
    format: str
    extension: str
    tools: tuple[str, ...] = ()

    @property
    def marker(self) -> str:
        return f"FLAG{{benchmark_{self.name.replace('-', '_')}}}"


TECHNIQUES = (
    Technique("png-lsb", "PNG", "png"),
    Technique("bmp-lsb", "BMP", "bmp"),
    Technique("steghide-jpeg", "JPEG", "jpg", ("Pillow", "steghide")),
    Technique("steghide-wav", "WAV", "wav", ("steghide",)),
    Technique("zip-comment", "ZIP", "zip"),
    Technique("zip-password", "ZIP", "zip", ("zip", "unzip")),
    Technique("ooxml-hidden-text", "DOCX", "docx"),
    Technique("rtf-hidden-text", "RTF", "rtf"),
    Technique("whitespace", "UTF-8", "txt"),
    Technique("zero-width", "UTF-8", "txt"),
    Technique("qr-png", "PNG", "png", ("qrcode", "zbarimg")),
)


class CorpusError(Exception):
    """An input, tool or output failed a corpus requirement."""


def digest(data: bytes) -> str:
    return sha256(data).hexdigest()


def read_small(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise CorpusError(f"Missing or invalid fixture: {path.name}")
    with path.open("rb") as stream:
        data = stream.read(MAX_FILE + 1)
    if not 0 < len(data) <= MAX_FILE:
        raise CorpusError(f"Size outside fixture budget: {path.name}")
    return data


def require_version(package: str, expected: str) -> None:
    try:
        installed = version(package)
    except PackageNotFoundError:
        raise CorpusError(f"{package}=={expected} is required for complete generation") from None
    if installed != expected:
        raise CorpusError(f"{package}=={expected} is required for complete generation (found {installed})")


def png(width: int, height: int, channels: int, samples: bytes) -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    row = width * channels
    raw = b"".join(b"\x00" + samples[start:start + row] for start in range(0, len(samples), row))
    header = struct.pack(">IIBBBBB", width, height, 8, 0 if channels == 1 else 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(raw, 0)) + chunk(b"IEND", b"")


def lsb_image(fmt: str, marker: str | None) -> bytes:
    width, height = 24, 8
    pixels = bytearray(32 + 2 * ((i * 19 + i // 13) % 96) for i in range(width * height * 3))
    if marker is not None:
        for pos, value in enumerate(marker.encode("ascii")):
            for bit in range(8):
                pixels[pos * 8 + bit] |= (value >> bit) & 1
    if fmt == "PNG":
        return png(width, height, 3, pixels)
    # Store top-down BGR rows. Width is divisible by four, so no padding is needed.
    header = struct.pack("<2sIHHI", b"BM", 54 + len(pixels), 0, 0, 54)
    dib = struct.pack("<IiiHHIIiiII", 40, width, -height, 1, 24, 0, len(pixels), 0, 0, 0, 0)
    return header + dib + pixels


def stored_zip(members: dict[str, bytes], comment: bytes = b"") -> bytes:
    output = BytesIO()
    with ZipFile(output, "w") as archive:
        for name, contents in sorted(members.items()):
            entry = ZipInfo(name, ZIP_DATE)
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, contents, compress_type=ZIP_STORED)
        archive.comment = comment
    return output.getvalue()


def docx(marker: str | None) -> bytes:
    hidden = f"<w:r><w:rPr><w:vanish/></w:rPr><w:t>{marker}</w:t></w:r>" if marker else ""
    document = (
        f'<w:document xmlns:w="{WORD_NS}"><w:body><w:p>'
        f"<w:r><w:t>{NOTE}</w:t></w:r>{hidden}</w:p></w:body></w:document>"
    )
    types = (
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Override PartName="/word/document.xml" ContentType='
        '"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>'
    )
    relationships = (
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/'
        '2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>'
    )
    return stored_zip({
        "[Content_Types].xml": types.encode("ascii"),
        "_rels/.rels": relationships.encode("ascii"),
        "word/document.xml": document.encode("ascii"),
    })


def rtf(marker: str | None) -> bytes:
    hidden = ""
    if marker:
        escaped = marker.replace("{", r"\{").replace("}", r"\}")
        hidden = fr"{{\v {escaped}}}"
    return (r"{\rtf1\ansi " + NOTE + hidden + "}").encode("ascii")


def text_carrier(technique: str, marker: str | None) -> bytes:
    if marker is None:
        return (NOTE + "\n").encode("utf-8")
    symbols = (" ", "\t") if technique == "whitespace" else ("\u200b", "\u200c")
    encoded = "".join(symbols[int(bit)] for value in marker.encode("ascii") for bit in f"{value:08b}")
    return (NOTE + encoded + "\n").encode("utf-8")


def qr_image(marker: str | None) -> bytes:
    modules, border, scale = 29, 4, 4  # QR version 3
    if marker is None:
        matrix = [[False] * modules for _ in range(modules)]
        for y in range(12, 17):
            matrix[y][12:17] = [True] * 5
    else:
        require_version("qrcode", "8.2")
        import qrcode

        code = qrcode.QRCode(version=3, error_correction=qrcode.constants.ERROR_CORRECT_M,
                             box_size=1, border=0, mask_pattern=3)
        code.add_data(marker, optimize=0)
        code.make(fit=False)
        matrix = code.get_matrix()
    cell_width = modules + border * 2
    white = [False] * cell_width
    padded = [white] * border + [[False] * border + row + [False] * border for row in matrix] + [white] * border
    pixels = b"".join(b"".join((b"\x00" if black else b"\xff") * scale for black in row) * scale for row in padded)
    return png(cell_width * scale, cell_width * scale, 1, pixels)


def jpeg_cover() -> bytes:
    require_version("Pillow", "13.0.0")
    from PIL import Image, features

    if features.version("libjpeg_turbo") != "3.2.0":
        raise CorpusError("libjpeg-turbo 3.2.0 is required to generate the JPEG control")
    output = BytesIO()
    pixels = random.Random(4500).randbytes(64 * 64 * 3)
    Image.frombytes("RGB", (64, 64), pixels).save(
        output, "JPEG", quality=85, subsampling=0, optimize=False
    )
    return output.getvalue()


def wav_cover() -> bytes:
    output = BytesIO()
    rng = random.Random(4501)
    samples = array("h", (rng.randrange(-8192, 8192) for _ in range(2048)))
    with wave.open(output, "wb") as audio:
        audio.setparams((1, 2, 8000, 0, "NONE", "not compressed"))
        audio.writeframes(samples.tobytes())
    return output.getvalue()


def generated(technique: Technique, marker: str | None) -> bytes:
    name = technique.name
    if name in {"png-lsb", "bmp-lsb"}:
        return lsb_image(technique.format, marker)
    if name == "steghide-jpeg":
        return jpeg_cover()
    if name == "steghide-wav":
        return wav_cover()
    if name in {"zip-comment", "zip-password"}:
        return stored_zip({"note.txt": NOTE.encode("ascii")}, (marker or "").encode("ascii"))
    if name == "ooxml-hidden-text":
        return docx(marker)
    if name == "rtf-hidden-text":
        return rtf(marker)
    if name in {"whitespace", "zero-width"}:
        return text_carrier(name, marker)
    if name == "qr-png":
        return qr_image(marker)
    raise CorpusError(f"Unknown technique: {name}")


def pinned(technique: Technique, seed_dir: Path) -> bytes:
    pin = NATIVE_PINS[technique.name]
    filename = f"{technique.name}.{technique.extension}"
    data = read_small(seed_dir / filename)
    if len(data) != pin.size or digest(data) != pin.sha256:
        raise CorpusError(f"Pinned fixture checksum or size mismatch: {filename}")
    return data


def creation_args(technique: Technique) -> tuple[str, ...]:
    if technique.name == "zip-password":
        return ("zip", "-q", "-X", "-0", "-P", PASSPHRASE, "positive.zip", "marker.txt")
    extension = technique.extension
    return ("steghide", "embed", "-q", "-cf", f"cover.{extension}", "-ef", "marker.txt",
            "-sf", f"positive.{extension}", "-p", PASSPHRASE, "-e", "rijndael-128", "cbc")


def provenance(technique: Technique, native: bool) -> dict:
    result = {"origin": "Original Dayı synthetic fixture", "source": "benchmarks/generate.py"}
    if native:
        pin = NATIVE_PINS[technique.name]
        inputs = {"marker.txt": digest(technique.marker.encode("ascii"))}
        if pin.cover_sha256 is not None:
            inputs[f"cover.{technique.extension}"] = pin.cover_sha256
        result.update(
            command=list(creation_args(technique)),
            tool_version=pin.tool_version,
            inputs_sha256=inputs,
            nondeterminism=("Random traditional encryption header" if technique.name == "zip-password"
                            else "Random CBC initialization vector and encryption padding"),
            verification=("Info-ZIP UnZip and Python zipfile" if technique.name == "zip-password"
                          else "Steghide extraction and clean-cover rejection"),
        )
    return result


def publish(destination: Path, contents: dict[str, bytes]) -> None:
    # mkdir claims the name exclusively even if another process got here
    # during generation. The manifest is written last as the completion marker.
    destination.mkdir(mode=0o700)
    created = []
    try:
        for filename, data in contents.items():
            path = destination / filename
            with path.open("xb") as stream:
                created.append(path)
                stream.write(data)
    except BaseException:
        for path in reversed(created):
            path.unlink()
        destination.rmdir()
        raise


def materialize(destination: Path, *, seed_dir: Path = NATIVE_DIR) -> dict:
    if destination.is_symlink() or destination.exists():
        raise CorpusError("Output directory must not already exist")
    # Validate all inputs and build in memory before touching the destination.
    contents: dict[str, bytes] = {}
    entries = []
    for technique in TECHNIQUES:
        for positive in (True, False):
            marker = technique.marker if positive else None
            native = positive and technique.name in NATIVE_PINS
            data = pinned(technique, seed_dir) if native else generated(technique, marker)
            if not 0 < len(data) <= MAX_FILE:
                raise CorpusError(f"Size outside fixture budget: {technique.name}")
            pin = NATIVE_PINS.get(technique.name)
            if not positive and pin and pin.cover_sha256 and digest(data) != pin.cover_sha256:
                raise CorpusError(f"Regenerated control differs from the original cover: {technique.name}")
            classification = "positive" if positive else "negative"
            identity = f"{technique.name}-{classification}"
            filename = f"{identity}.{technique.extension}"
            contents[filename] = data
            entries.append({
                "id": identity, "path": filename, "format": technique.format, "technique": technique.name,
                "classification": classification, "expected_flag": marker, "required_tools": list(technique.tools),
                "size": len(data), "sha256": digest(data), "license": "MIT",
                "reproducibility_profile": "hash-pinned-native" if native else "deterministic-generated",
                "test_passphrase": PASSPHRASE if native else None,
                "provenance": provenance(technique, native),
            })
    manifest = {"schema_version": 1, "generator_version": GENERATOR_VERSION, "fixtures": entries}
    contents["manifest.json"] = (json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    if sum(map(len, contents.values())) > MAX_CORPUS:
        raise CorpusError("Corpus exceeds the storage budget")

    publish(destination, contents)
    return manifest


def run_native(directory: Path, args: tuple[str, ...], *, expected: int = 0) -> bytes:
    executable = shutil.which(args[0])
    if executable is None:
        raise CorpusError(f"Missing required native tool: {args[0]}")
    result = subprocess.run(
        [str(Path(executable).resolve()), *args[1:]], cwd=directory, stdin=subprocess.DEVNULL,
        env={"PATH": os.defpath, "HOME": str(directory), "LC_ALL": "C", "TZ": "UTC"},
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=NATIVE_TIMEOUT, check=False,
    )
    if result.returncode != expected:
        raise CorpusError(f"{args[0]} {args[1]} exited {result.returncode}, expected {expected}")
    return result.stdout


def prepare_native(directory: Path, technique: Technique) -> None:
    if technique.name != "zip-password":
        (directory / f"cover.{technique.extension}").write_bytes(generated(technique, None))
    source = directory / "marker.txt"
    source.write_bytes(technique.marker.encode("ascii"))
    source.chmod(0o644)
    os.utime(source, (ZIP_TIMESTAMP, ZIP_TIMESTAMP))


def verify_native_bytes(directory: Path, technique: Technique, sample: str) -> None:
    expected = technique.marker.encode("ascii")
    if technique.name == "zip-password":
        with ZipFile(directory / sample) as archive:
            member = archive.getinfo("marker.txt")
            if not member.flag_bits & 1 or member.file_size != len(expected):
                raise CorpusError("Password ZIP does not have the expected encrypted member")
            with archive.open(member, pwd=PASSPHRASE.encode("ascii")) as stream:
                if stream.read(len(expected) + 1) != expected:
                    raise CorpusError("Password ZIP did not contain its encrypted marker")
        result = run_native(directory, ("unzip", "-p", "-P", PASSPHRASE, sample, "marker.txt"))
    else:
        extracted = sample + ".txt"
        run_native(directory, ("steghide", "extract", "-q", "-sf", sample, "-xf", extracted,
                               "-p", PASSPHRASE))
        result = read_small(directory / extracted)
    if result != expected:
        raise CorpusError(f"Marker extraction failed for {sample}")


def verify_native() -> list[dict]:
    """Verify pinned and freshly produced native samples, with clean controls."""
    results = []
    for technique in TECHNIQUES:
        if technique.name not in NATIVE_PINS:
            continue
        with TemporaryDirectory(prefix="dayi-benchmark-native-") as temporary:
            directory = Path(temporary)
            prepare_native(directory, technique)
            original = pinned(technique, NATIVE_DIR)
            pinned_name = f"pinned.{technique.extension}"
            (directory / pinned_name).write_bytes(original)
            verify_native_bytes(directory, technique, pinned_name)

            run_native(directory, creation_args(technique))
            fresh_name = f"positive.{technique.extension}"
            fresh = read_small(directory / fresh_name)
            verify_native_bytes(directory, technique, fresh_name)
            if technique.name == "zip-password":
                clean = directory / "cover.zip"
                clean.write_bytes(generated(technique, None))
                with ZipFile(clean) as archive:
                    member = archive.getinfo("note.txt")
                    if member.flag_bits & 1 or archive.read(member) != NOTE.encode("ascii"):
                        raise CorpusError("ZIP clean control does not contain its ordinary note")
            else:
                extracted = "negative.txt"
                run_native(directory, ("steghide", "extract", "-q", "-sf", f"cover.{technique.extension}",
                                       "-xf", extracted, "-p", PASSPHRASE), expected=1)
                if (directory / extracted).exists():
                    raise CorpusError("Steghide unexpectedly wrote data from the clean cover")
            if sum(entry.stat().st_size for entry in directory.iterdir()) > MAX_CORPUS:
                raise CorpusError("Native verification exceeded the temporary storage budget")
            results.append({
                "technique": technique.name, "pinned_sha256": digest(original), "fresh_sha256": digest(fresh),
                "fresh_size": len(fresh), "marker_recovered": True, "clean_control": True,
            })
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path, help="new directory with an existing parent")
    mode.add_argument("--verify-native", action="store_true", help="verify pinned, fresh and clean native samples")
    args = parser.parse_args()
    try:
        if args.verify_native:
            # Both subprocesses and this CLI inherit the per-file write cap.
            import resource

            soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
            limit = MAX_FILE if soft == resource.RLIM_INFINITY else min(soft, MAX_FILE)
            resource.setrlimit(resource.RLIMIT_FSIZE, (limit, hard))
            print(json.dumps(verify_native(), indent=2, sort_keys=True))
        else:
            manifest = materialize(args.output)
            print(f"Wrote {len(manifest['fixtures'])} synthetic fixtures and manifest.json")
    except (CorpusError, OSError, subprocess.TimeoutExpired) as exc:
        print(f"Benchmark corpus: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
