#!/usr/bin/env python3
"""Run bounded, seeded parser checks on generated fixtures (Linux development only).

Run with --mode extended for more cases; use --target, --seed and --case
to replay a reported fixture. Cases contain no code or external references.
"""
from __future__ import annotations

import argparse
import base64
from collections import Counter
from dataclasses import dataclass
import hashlib
from io import BytesIO
import json
import logging
import os
from pathlib import Path
import random
import re
import signal
import socket
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import time
import zipfile
import zlib


MAX_INPUT = 4096
MAX_OUTPUT = 64 * 1024
MAX_TEMP_BYTES = 128 * 1024
MAX_WORKER_MEMORY = 384 * 1024 * 1024
CASE_SECONDS = 3.0
MODES = {"smoke": (4, 15.0, 40.0), "extended": (24, 60.0, 180.0)}
OPTIONAL = {"pdf": "pypdf", "pcap": "scapy", "pcapng": "scapy"}
ROOT = Path(__file__).resolve().parents[1]
FLAG = "FLAG{fixture}"


@dataclass(frozen=True)
class Fixture:
    data: bytes
    # Only explicitly chosen, non-structural text is eligible for replacement.
    text: bytes = b""


class Interrupted(Exception):
    """The parent received SIGTERM while supervising a case."""


def stop_parent(_signum: int, _frame: object) -> None:
    raise Interrupted


def png_fixture() -> Fixture:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    # A tiny grayscale row with known low bits and a stored deflate block.
    bits = marker_bits()
    header = struct.pack(">IIBBBBB", len(bits), 1, 8, 0, 0, 0, 0)
    return Fixture(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header)
                   + chunk(b"IDAT", zlib.compress(b"\x00" + bits, level=0)) + chunk(b"IEND", b""))


def bmp_fixture() -> Fixture:
    bits = marker_bits()
    bits += b"\x00" * (-len(bits) % 3)
    width = len(bits) // 3
    pixels = bits + b"\x00" * (-len(bits) % 4)
    header = struct.pack("<2sIHHI", b"BM", 54 + len(pixels), 0, 0, 54)
    info = struct.pack("<IiiHHIIiiII", 40, width, 1, 1, 24, 0, len(pixels), 0, 0, 0, 0)
    return Fixture(header + info + pixels)


def marker_bits() -> bytes:
    return bytes((byte >> bit) & 1 for byte in FLAG.encode() for bit in range(8))


def docx_fixture(*, malformed_xml: bool = False) -> Fixture:
    package = BytesIO()
    types = (
        b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        b'<Override PartName="/word/document.xml" ContentType="application/'
        b'vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>'
    )
    relations = (
        b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/'
        b'2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>'
    )
    document = (
        b'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        b"<w:body><w:p><w:r><w:t>" + FLAG.encode() + b"</w:t></w:r></w:p></w:body></w:document>"
    )
    if malformed_xml:
        document = document[:-1]
    with zipfile.ZipFile(package, "w") as archive:
        for name, data in (("[Content_Types].xml", types), ("_rels/.rels", relations),
                           ("word/document.xml", document)):
            archive.writestr(zipfile.ZipInfo(name), data)
    return Fixture(package.getvalue())


def pdf_fixture() -> Fixture:
    pdf = bytearray(b"%PDF-1.4\n")
    offsets = []
    objects = (
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 20 20] >>",
        b"<< /Title (" + FLAG.encode() + b") >>",
    )
    for number, body in enumerate(objects, 1):
        offsets.append(len(pdf))
        pdf.extend(f"{number} 0 obj\n".encode() + body + b"\nendobj\n")
    xref = len(pdf)
    pdf.extend(b"xref\n0 5\n0000000000 65535 f \n")
    for offset in offsets:
        pdf.extend(f"{offset:010d} 00000 n \n".encode())
    pdf.extend(f"trailer\n<< /Size 5 /Root 1 0 R /Info 4 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
    return Fixture(bytes(pdf), FLAG.encode())


def capture_fixture(*, pcapng: bool) -> Fixture:
    # An Ethernet frame with a local experimental EtherType and inert payload.
    frame = b"\x02" + b"\x00" * 5 + b"\x02" + b"\x00" * 5 + b"\x88\xb5" + FLAG.encode()
    if not pcapng:
        header = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
        packet = struct.pack("<IIII", 0, 0, len(frame), len(frame))
        return Fixture(header + packet + frame, FLAG.encode())

    def block(kind: int, body: bytes) -> bytes:
        size = len(body) + 12
        return struct.pack("<II", kind, size) + body + struct.pack("<I", size)

    header = block(0x0a0d0d0a, struct.pack("<IHHq", 0x1a2b3c4d, 1, 0, -1))
    interface = block(1, struct.pack("<HHI", 1, 0, 65535))
    packet = block(6, struct.pack("<IIIII", 0, 0, 0, len(frame), len(frame))
                   + frame + b"\x00" * (-len(frame) % 4))
    return Fixture(header + interface + packet, FLAG.encode())


def fixtures() -> dict[str, tuple[Fixture, ...]]:
    png, bmp, docx = png_fixture(), bmp_fixture(), docx_fixture()
    rtf_marker = b"FLAG\\{fixture\\}"
    rtf = Fixture(b"{\\rtf1\\ansi {\\v " + rtf_marker + b"}}", rtf_marker)
    return {
        "png": (png,),
        "bmp": (bmp,),
        "image-header": (png, bmp, Fixture(base64.b64decode(
            "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7"
        ))),
        "document-header": (docx, rtf),
        "zip-ooxml": (docx,),
        "rtf": (rtf,),
        "text": (Fixture(b"fixture\n" + base64.b64encode(FLAG.encode()) + b"\n"),),
        "pdf": (pdf_fixture(),),
        "pcap": (capture_fixture(pcapng=False),),
        "pcapng": (capture_fixture(pcapng=True),),
    }


def cases(fixtures_for_target: tuple[Fixture, ...], seed: int, target: str, count: int):
    """Produce seeds plus truncations, harmless tails and fixed-width text edits."""
    rng = random.Random(f"{seed}:{target}")
    for index in range(count):
        fixture = fixtures_for_target[index % len(fixtures_for_target)]
        data = fixture.data
        if index < len(fixtures_for_target):
            yield data, "seed", "accepted"
        elif index % 3 == 0:
            end = int(rng.random() * len(data))
            yield data[:end], f"truncate:{end}", "either"
        elif index % 3 == 1:
            count_spaces = 1 + int(rng.random() * 8)
            yield data + b" " * count_spaces, f"trailing-space:{count_spaces}", "either"
        elif target == "zip-ooxml":
            yield docx_fixture(malformed_xml=True).data, "incomplete-xml", "rejected"
        elif target == "png":
            yield data[:-1] + bytes([data[-1] ^ 1]), "iend-checksum", "rejected"
        elif fixture.text:
            yield data.replace(fixture.text, b"A" * len(fixture.text), 1), "replace-text", "either"
        else:
            end = len(data) - 1 - int(rng.random() * min(12, len(data)))
            yield data[:end], f"truncate-tail:{end}", "either"


def check_output(size: int) -> None:
    if size > MAX_OUTPUT:
        raise AssertionError("retained output exceeds harness budget")


def check_seed(required: bool, valid: bool) -> None:
    if required and not valid:
        raise AssertionError("valid seed did not produce the expected result")


def parse_case(target: str, path: Path, required: bool) -> str:
    # These synchronous entry points let the parent observe timeouts and
    # exceptions directly. They do not start Dayı's plugin subprocesses.
    pattern = re.compile(r"FLAG\{fixture\}")
    if target in {"png", "bmp"}:
        from dayi.tools.chi_square import ImageParseError
        from dayi.tools.lsb import _analyze_lsb_sync

        try:
            lines, texts = _analyze_lsb_sync(path, CASE_SECONDS, threading.Event())
        except ImageParseError:
            check_seed(required, False)
            return "rejected"
        check_output(sum(len(value) for value in lines + texts))
        check_seed(required, any(FLAG in value for value in texts))
    elif target == "image-header":
        from dayi.image_analysis import ImageSafetyError, inspect_image_dimensions

        try:
            width, height, frames = inspect_image_dimensions(path, image_module=False)
        except ImageSafetyError:
            check_seed(required, False)
            return "rejected"
        check_seed(required, width > 0 and height == frames == 1)
    elif target in {"document-header", "zip-ooxml", "rtf"}:
        from dayi.document.detect import DocumentType, UnsafeOpenXML, detect_document_type, validate_zip_members
        from dayi.document.openxml import analyze_document
        from dayi.document.rtf import analyze_rtf_document

        if target == "document-header":
            kind = detect_document_type(path)
            with path.open("rb") as stream:
                header = stream.read(5)
            expected = DocumentType.RTF if header == b"{\\rtf" else DocumentType.DOCX
            check_seed(required, kind is expected)
            return "accepted" if kind is expected else "rejected"
        if target == "zip-ooxml":
            try:
                with zipfile.ZipFile(path) as archive:
                    validate_zip_members(archive)
            except (zipfile.BadZipFile, UnsafeOpenXML):
                check_seed(required, False)
                return "rejected"
        analyze = analyze_rtf_document if target == "rtf" else analyze_document
        result = analyze(path, pattern, workspace=Path("workspace"))
        check_output(result.expanded_bytes + sum(item.size for item in result.extracted_artifacts)
                     + sum(len(item.value.encode("utf-8")) for item in result.findings))
        check_seed(required, any(FLAG in item.value for item in result.findings))
        if any(error.startswith("OpenXML analysis failed safely:")
               or "internal parser error" in error.lower() for error in result.errors):
            raise AssertionError("document analyzer reported an internal parser error")
        if result.errors:
            return "rejected"
    elif target == "text":
        from dayi.text_stego import MAX_DECODE_DEPTH, analyze_text_file

        analysis = analyze_text_file(path, pattern)
        check_output(analysis.aggregate_decoded_bytes)
        if any(item.depth > MAX_DECODE_DEPTH for item in analysis.candidates):
            raise AssertionError("text decoder exceeded its depth budget")
        check_seed(required, any(FLAG in item.flags_found for item in analysis.candidates))
    elif target == "pdf":
        from dayi.tools.pdf_scanner import EncryptedPDFError, PDFSafetyError, _extract_pdf_isolated
        from pypdf.errors import PdfReadError

        try:
            result = _extract_pdf_isolated(path, CASE_SECONDS)
        except (PdfReadError, EncryptedPDFError, PDFSafetyError):
            check_seed(required, False)
            return "rejected"
        check_output(len(result.stdout.encode("utf-8")))
        check_seed(required, FLAG in result.stdout)
    else:  # pcap or pcapng, validated by the parent
        from dayi.tools.pcap_scanner import PCAPSafetyError, _extract_pcap_isolated
        from scapy.error import Scapy_Exception

        try:
            result = _extract_pcap_isolated(path, None, CASE_SECONDS)
        except (Scapy_Exception, PCAPSafetyError, EOFError):
            check_seed(required, False)
            return "rejected"
        check_output(len(result.text.encode("utf-8")))
        check_seed(required, result.packets_scanned == 1 and FLAG in result.text)
    return "accepted"


def restrict_worker(event: str, args: tuple) -> None:
    """Stop this harness from launching commands or accessing remote services."""
    if event in {"subprocess.Popen", "os.system", "os.exec", "os.posix_spawn",
                 "os.fork", "os.forkpty", "socket.getaddrinfo", "socket.gethostbyname",
                 "socket.gethostbyaddr", "socket.getnameinfo"}:
        raise PermissionError("parser worker cannot launch commands or resolve hosts")
    if event == "socket.__new__":
        if args[1] not in (socket.AF_UNIX, socket.AF_NETLINK):
            raise PermissionError("parser worker cannot open external sockets")
    if event in {"socket.connect", "socket.sendto", "socket.bind"}:
        # Scapy may query the local kernel for interface metadata on import.
        if args[0].family != socket.AF_NETLINK:
            raise PermissionError("parser worker cannot communicate with external services")
    if event == "open" and args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC):
        if args[0] != "result.json":
            raise PermissionError("parser worker may write only its status file")
    if event in {"os.mkdir", "os.link", "os.symlink", "os.rename", "os.remove"}:
        raise PermissionError("parser worker may not create or modify workspace entries")


def worker(target: str, expected: str) -> None:
    import resource
    import traceback

    sys.path.insert(0, str(ROOT))
    sys.addaudithook(restrict_worker)
    for name, bound in (
        (resource.RLIMIT_AS, MAX_WORKER_MEMORY),
        (resource.RLIMIT_CPU, 3),
        (resource.RLIMIT_FSIZE, MAX_OUTPUT),
        (resource.RLIMIT_NOFILE, 64),
        (resource.RLIMIT_CORE, 0),
    ):
        resource.setrlimit(name, (bound, bound))
    logging.disable(logging.CRITICAL)
    path = Path("input.bin")
    try:
        if path.stat().st_size > MAX_INPUT:
            raise AssertionError("input exceeds harness budget")
        outcome = parse_case(target, path, expected == "accepted")
        if expected != "either" and outcome != expected:
            raise AssertionError(f"fixture should be {expected}")
        result = {"outcome": outcome}
    except Exception as exc:
        frame = traceback.extract_tb(exc.__traceback__)[-1]
        result = {"outcome": "failure", "signature": f"{type(exc).__name__}:{Path(frame.filename).name}:{frame.name}"}
    result["peak_rss_kib"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    Path("result.json").write_text(json.dumps(result), encoding="utf-8")


def run_case(target: str, data: bytes, expected: str, seconds: float) -> dict:
    if len(data) > MAX_INPUT:
        raise ValueError("fixture exceeds input budget")
    with TemporaryDirectory(prefix="dayi-parser-case-") as directory:
        root = Path(directory)
        (root / "input.bin").write_bytes(data)
        # Defer termination until we have a handle on the new session.
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGINT})
        process = None
        try:
            process = subprocess.Popen(
                [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--worker", target, expected],
                cwd=root, env={"HOME": directory, "TMPDIR": directory, "LC_ALL": "C"},
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)
            code = process.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            code = None
        finally:
            try:
                if process is not None and process.poll() is None:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait(timeout=1)
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        # The worker cannot spawn other processes; verify its session is gone.
        try:
            os.killpg(process.pid, 0)
        except ProcessLookupError:
            pass
        else:
            return {"outcome": "failure", "signature": "worker-group-not-empty"}
        if code is None:
            return {"outcome": "failure", "signature": "worker-timeout"}
        if code:
            return {"outcome": "failure", "signature": f"worker-exit:{code}"}
        used = 0
        for entry in root.rglob("*"):
            if entry.is_symlink():
                return {"outcome": "failure", "signature": "unexpected-temp-symlink"}
            used += entry.stat().st_size
            if used > MAX_TEMP_BYTES:
                return {"outcome": "failure", "signature": "temp-storage-budget"}
        result_path = root / "result.json"
        try:
            with result_path.open("rb") as stream:
                raw = stream.read(1025)
            if len(raw) > 1024:
                raise ValueError("status exceeds limit")
            return json.loads(raw)
        except (OSError, ValueError):
            return {"outcome": "failure", "signature": "invalid-worker-status"}


def main() -> int:
    from importlib.util import find_spec

    inputs = fixtures()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=MODES, default="smoke")
    parser.add_argument("--seed", type=int, default=4244)
    parser.add_argument("--target", choices=inputs)
    parser.add_argument("--case", type=int, help="zero-based case index, with --target")
    parser.add_argument("--require-extras", action="store_true", help="fail if an optional parser is absent")
    args = parser.parse_args()
    if not sys.platform.startswith("linux"):
        parser.error("Linux is required for worker process and resource limits")
    count, target_seconds, total_seconds = MODES[args.mode]
    if args.case is not None and (args.target is None or not 0 <= args.case < count):
        parser.error("--case requires --target and an index in the selected mode")
    started = time.monotonic()
    groups: dict[tuple[str, str], dict] = {}
    summary = {}
    missing = []
    for target in ([args.target] if args.target else inputs):
        dependency = OPTIONAL.get(target)
        if dependency and find_spec(dependency) is None:
            missing.append(target)
            summary[target] = {"skipped": dependency, "executed": 0}
            continue
        target_start = time.monotonic()
        stats: Counter[str] = Counter()
        peak = 0
        unique = set()
        corpus = hashlib.sha256()
        generated = 0
        for index, (data, mutation, expected) in enumerate(cases(inputs[target], args.seed, target, count)):
            if args.case is not None and index != args.case:
                continue
            now = time.monotonic()
            remaining = min(started + total_seconds, target_start + target_seconds) - now
            if remaining <= 0:
                stats["budget_exhausted"] += 1
                break
            digest = hashlib.sha256(data).digest()
            generated += 1
            unique.add(digest)
            corpus.update(digest)
            result = run_case(target, data, expected, min(remaining, CASE_SECONDS))
            stats[result["outcome"]] += 1
            peak = max(peak, result.get("peak_rss_kib", 0))
            if result["outcome"] == "failure":
                signature = result["signature"]
                case = groups.setdefault((target, signature), {
                    "target": target, "signature": signature, "case": index, "mutation": mutation,
                    "input_bytes": len(data), "sha256": digest.hex(), "count": 0,
                })
                case["count"] += 1
        summary[target] = {
            "planned": 1 if args.case is not None else count,
            "generated": generated, "unique": len(unique), "corpus_sha256": corpus.hexdigest(),
            "executed": sum(stats[key] for key in ("accepted", "rejected", "failure")),
            **stats, "peak_worker_rss_kib": peak, "seconds": round(time.monotonic() - target_start, 3),
        }
    print(json.dumps({
        "mode": args.mode, "seed": args.seed, "targets": summary, "failures": list(groups.values()),
        "seconds": round(time.monotonic() - started, 3),
    }, indent=2))
    return int(bool(groups or (missing and (args.require_extras or args.target))
                    or any(item.get("budget_exhausted") for item in summary.values())))


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--worker":
        if sys.argv[2] not in fixtures() or sys.argv[3] not in {"accepted", "rejected", "either"}:
            raise SystemExit(2)
        worker(sys.argv[2], sys.argv[3])
    else:
        signal.signal(signal.SIGTERM, stop_parent)
        try:
            raise SystemExit(main())
        except Interrupted:
            raise SystemExit(143) from None
