"""Development-only checks that decode the fixtures without the solver."""
from collections import Counter
from hashlib import sha256
from importlib.util import find_spec
from io import BytesIO
import json
from pathlib import Path
import re
import struct
import wave
from xml.etree import ElementTree
from zipfile import ZipFile
import zlib

import pytest

from benchmarks import generate as corpus


SCHEMA = Path(__file__).with_name("manifest.schema.json")
TECHNIQUES = {item.name: item for item in corpus.TECHNIQUES}
NATIVE = {"steghide-jpeg", "steghide-wav", "zip-password"}


def read_png(blob):
    assert blob.startswith(b"\x89PNG\r\n\x1a\n")
    pos = 8
    chunks = {}
    while pos < len(blob):
        length, kind = struct.unpack_from(">I4s", blob, pos)
        payload = blob[pos + 8:pos + 8 + length]
        crc, = struct.unpack_from(">I", blob, pos + 8 + length)
        assert zlib.crc32(kind + payload) == crc
        assert kind not in chunks
        chunks[kind] = payload
        pos += length + 12
    assert list(chunks) == [b"IHDR", b"IDAT", b"IEND"] and chunks[b"IEND"] == b""
    width, height, depth, color, compression, filtering, interlace = struct.unpack(">IIBBBBB", chunks[b"IHDR"])
    assert depth == 8 and color in (0, 2) and not (compression or filtering or interlace)
    stride = width * (3 if color == 2 else 1) + 1
    pixels = zlib.decompress(chunks[b"IDAT"])
    assert len(pixels) == height * stride
    assert not any(pixels[::stride])  # filter 0 for every generated row
    return b"".join(pixels[i + 1:i + stride] for i in range(0, len(pixels), stride))


def read_bmp(blob):
    offset, = struct.unpack_from("<I", blob, 10)
    _, width, height, planes, bits, compression = struct.unpack_from("<IiiHHI", blob, 14)
    assert blob[:2] == b"BM" and planes == 1 and bits == 24 and compression == 0
    stride = (width * 3 + 3) // 4 * 4
    assert height and len(blob) == offset + stride * abs(height)
    rows = [blob[p:p + width * 3] for p in range(offset, len(blob), stride)]
    return b"".join(rows if height < 0 else reversed(rows))


@pytest.mark.parametrize("name,decode", [("png-lsb", read_png), ("bmp-lsb", read_bmp)])
def test_lsb_hides_marker_in_pixels(name, decode):
    technique = TECHNIQUES[name]
    marker = technique.marker.encode("ascii")
    positive = corpus.generated(technique, technique.marker)
    negative = corpus.generated(technique, None)
    pixels, clean = decode(positive), decode(negative)
    assert len(pixels) == len(clean)
    assert bytes(value & 0xfe for value in pixels) == clean
    bits = [value % 2 for value in pixels]
    recovered = bytes(int("".join(map(str, bits[i:i + 8][::-1])), 2) for i in range(0, len(bits), 8))
    assert recovered.rstrip(b"\0") == marker
    assert marker not in positive


def test_zip_archive_comment():
    technique = TECHNIQUES["zip-comment"]
    for marker in (technique.marker, None):
        with ZipFile(BytesIO(corpus.generated(technique, marker))) as archive:
            assert archive.namelist() == ["note.txt"]
            assert archive.comment.decode("ascii") == (marker or "")
            assert archive.read("note.txt") == corpus.NOTE.encode("ascii")


def test_encrypted_zip_and_clean_control():
    technique = TECHNIQUES["zip-password"]
    data = corpus.pinned(technique, corpus.NATIVE_DIR)
    with ZipFile(BytesIO(data)) as archive:
        member = archive.getinfo("marker.txt")
        assert member.flag_bits & 1
        assert member.date_time == (2000, 1, 1, 0, 0, 0)
        with pytest.raises(RuntimeError, match="password required"):
            archive.read(member)
        assert archive.read(member, pwd=corpus.PASSPHRASE.encode("ascii")) == technique.marker.encode("ascii")
    with ZipFile(BytesIO(corpus.generated(technique, None))) as archive:
        assert not archive.getinfo("note.txt").flag_bits & 1
        assert archive.read("note.txt") == corpus.NOTE.encode("ascii")


def test_ooxml_visibility():
    technique = TECHNIQUES["ooxml-hidden-text"]
    ns = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}
    for marker in (technique.marker, None):
        with ZipFile(BytesIO(corpus.generated(technique, marker))) as archive:
            assert archive.namelist() == ["[Content_Types].xml", "_rels/.rels", "word/document.xml"]
            document = ElementTree.fromstring(archive.read("word/document.xml"))
        hidden, visible = [], []
        for run in document.findall(".//w:r", ns):
            target = hidden if run.find("w:rPr/w:vanish", ns) is not None else visible
            target.append(run.find("w:t", ns).text)
        assert visible == [corpus.NOTE]
        assert hidden == ([marker] if marker else [])


def test_rtf_visibility():
    technique = TECHNIQUES["rtf-hidden-text"]
    for marker in (technique.marker, None):
        data = corpus.generated(technique, marker).decode("ascii")
        assert data.startswith(r"{\rtf1\ansi ") and data.endswith("}")
        hidden = re.search(r"\{\\v ((?:\\[{}]|[^{}])*)\}", data)
        if marker:
            assert hidden and hidden[1].replace(r"\{", "{").replace(r"\}", "}") == marker
            assert data[:hidden.start()].endswith(corpus.NOTE)
        else:
            assert not hidden and data.endswith(corpus.NOTE + "}")


@pytest.mark.parametrize("name,alphabet", [("whitespace", " \t"), ("zero-width", "\u200b\u200c")])
def test_text_marker(name, alphabet):
    technique = TECHNIQUES[name]
    clean = corpus.generated(technique, None).decode("utf-8").removesuffix("\n")
    encoded = corpus.generated(technique, technique.marker).decode("utf-8").removesuffix("\n")
    assert clean == corpus.NOTE and encoded.startswith(clean)
    tail = encoded[len(clean):]
    assert len(tail) == len(technique.marker) * 8 and set(tail) == set(alphabet)
    digits = "".join(str(alphabet.index(char)) for char in tail)
    assert bytes(int(digits[i:i + 8], 2) for i in range(0, len(digits), 8)).decode("ascii") == technique.marker


def test_pinned_seed_inventory_and_wav_cover():
    expected = {"steghide-jpeg.jpg", "steghide-wav.wav", "zip-password.zip"}
    assert {path.name for path in corpus.NATIVE_DIR.iterdir()} == expected
    for name in NATIVE:
        technique = TECHNIQUES[name]
        assert corpus.pinned(technique, corpus.NATIVE_DIR)
    technique = TECHNIQUES["steghide-wav"]
    for data in (corpus.pinned(technique, corpus.NATIVE_DIR), corpus.generated(technique, None)):
        with wave.open(BytesIO(data)) as stream:
            assert (stream.getnchannels(), stream.getsampwidth(), stream.getframerate(),
                    stream.getnframes()) == (1, 2, 8000, 2048)
            assert len(stream.readframes(2048)) == 4096


@pytest.mark.parametrize("problem", ["missing", "corrupt", "symlink"])
def test_bad_pin_fails_without_publishing(tmp_path, problem):
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    seed = seeds / "steghide-jpeg.jpg"
    if problem == "corrupt":
        original = corpus.pinned(TECHNIQUES["steghide-jpeg"], corpus.NATIVE_DIR)
        seed.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
    if problem == "symlink":
        seed.symlink_to(corpus.NATIVE_DIR / seed.name)
    destination = tmp_path / "output"
    with pytest.raises(corpus.CorpusError, match="fixture"):
        corpus.materialize(destination, seed_dir=seeds)
    assert not destination.exists()


def test_missing_dependency_is_explicit(monkeypatch):
    def absent(_name):
        raise corpus.PackageNotFoundError

    monkeypatch.setattr(corpus, "version", absent)
    with pytest.raises(corpus.CorpusError, match="Pillow==13.0.0"):
        corpus.jpeg_cover()
    with pytest.raises(corpus.CorpusError, match="qrcode==8.2"):
        corpus.qr_image(TECHNIQUES["qr-png"].marker)


def test_publish_never_replaces_an_existing_directory(tmp_path):
    destination = tmp_path / "existing"
    destination.mkdir()
    inode = destination.stat().st_ino
    with pytest.raises(FileExistsError):
        corpus.publish(destination, {"manifest.json": b"{}"})
    assert destination.stat().st_ino == inode and not list(destination.iterdir())


def test_full_regeneration_and_manifest(tmp_path):
    if not all(find_spec(package) for package in ("PIL", "qrcode")):
        pytest.skip("complete corpus requires the Pillow and qrcode development extras")
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    first, second = tmp_path / "first", tmp_path / "second"
    manifest = corpus.materialize(first)
    assert manifest == corpus.materialize(second)
    assert set(manifest) == set(schema["required"])
    assert Counter(entry["classification"] for entry in manifest["fixtures"]) == {"positive": 11, "negative": 11}
    assert Counter(entry["reproducibility_profile"] for entry in manifest["fixtures"]) == {
        "deterministic-generated": 19, "hash-pinned-native": 3,
    }
    expected = {
        "png-lsb", "bmp-lsb", "steghide-jpeg", "steghide-wav", "zip-comment", "zip-password",
        "ooxml-hidden-text", "rtf-hidden-text", "whitespace", "zero-width", "qr-png",
    }
    assert {entry["technique"] for entry in manifest["fixtures"]} == expected
    files = {"manifest.json"}
    for entry in manifest["fixtures"]:
        assert set(entry) == set(schema["$defs"]["fixture"]["required"])
        path = entry["path"]
        assert Path(path).name == path and path not in files
        data = (first / path).read_bytes()
        assert len(data) == entry["size"] and sha256(data).hexdigest() == entry["sha256"]
        assert entry["id"] == Path(path).stem
        assert entry["license"] == "MIT" and entry["provenance"]["source"] == "benchmarks/generate.py"
        if entry["reproducibility_profile"] == "hash-pinned-native":
            technique = TECHNIQUES[entry["technique"]]
            assert data == corpus.pinned(technique, corpus.NATIVE_DIR)
            assert entry["test_passphrase"] == corpus.PASSPHRASE
            assert entry["provenance"]["inputs_sha256"]["marker.txt"] == sha256(
                entry["expected_flag"].encode("ascii")
            ).hexdigest()
        files.add(path)
    assert {path.name for path in first.iterdir()} == {path.name for path in second.iterdir()} == files
    assert all((first / path).read_bytes() == (second / path).read_bytes() for path in files)
    with pytest.raises(corpus.CorpusError, match="already exist"):
        corpus.materialize(first)


def test_qr_positive_and_clean_control():
    if not all(find_spec(package) for package in ("cv2", "numpy", "qrcode")):
        pytest.skip("QR validation requires qrcode and OpenCV")
    import cv2
    import numpy

    technique = TECHNIQUES["qr-png"]
    detector = cv2.QRCodeDetector()
    for marker in (technique.marker, None):
        blob = corpus.qr_image(marker)
        assert len(read_png(blob)) == 148 * 148
        matrix = cv2.imdecode(numpy.frombuffer(blob, dtype=numpy.uint8), cv2.IMREAD_GRAYSCALE)
        decoded, _, _ = detector.detectAndDecode(matrix)
        assert decoded == (marker or "")
