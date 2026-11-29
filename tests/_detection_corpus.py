"""Deterministic synthetic headers for detection-caller equivalence tests.

Every caller migrated to ``dayi.filetype`` is compared with a frozen copy of
its previous implementation over this corpus: every signature in the central
table, every truncation, single-byte mutations, leading-byte shifts, padded
variants, caller-specific edge cases and seeded random headers.
"""
from __future__ import annotations

import itertools
import random

from dayi.filetype import SIGNATURES

# Inputs on which callers and the central table are known to differ, plus
# text-like and weak-signature inputs (T2.6 risks, D-049).
EDGE_CASES: tuple[bytes, ...] = (
    b"",
    b"PK\x05\x06\x00\x00",
    b"PK\x07\x08\x00\x00",
    b"\x89PNG",
    b"\x89PNG\r\n",
    b"x\x01",
    b"x\x02",
    b"x^",
    b"\x0a\x0d\x0d\x0a{\\rtf1",
    b" \t{\\RTF1",
    b"\x0b\x0c{\\rtf",
    b" " * 11 + b"{\\rtf",
    b" " * 12 + b"{\\rtf",
    b"\xef\xbb\xbf{\\rtf1",
    b"RIFF\x24\x00\x00\x00AVI ",
    b"RIFX\x24\x00\x00\x00WAVE",
    b"RIFFWAVE",
    b"\xef\xbb\xbfplain text with BOM",
    "Türkçe düz metin".encode("utf-8"),
    b"P2 meeting notes",
    b"BM is also text",
    b"MZ text",
    b"#!/bin/sh\necho no\n",
    b"GIF88a",
    b"%PDF",
    b" %PDF-1.7",
    b"\x00" * 16,
    b"\xff" * 16,
)

_PADDING: tuple[bytes, ...] = (
    b"\x00" * 16,
    b" plain text tail",
    bytes(range(0x80, 0x90)),
)


def signature_samples() -> tuple[bytes, ...]:
    """Minimal header for every combination of alternatives in the table."""
    samples: list[bytes] = []
    for signature in SIGNATURES:
        offsets = [offset for offset, _ in signature.fields]
        for values in itertools.product(*(alternatives for _, alternatives in signature.fields)):
            size = max(offset + len(value) for offset, value in zip(offsets, values))
            header = bytearray(b"\x24" * size)
            for offset, value in zip(offsets, values):
                header[offset:offset + len(value)] = value
            samples.append(bytes(header))
    return tuple(samples)


def corpus(*, seed: int = 0x7255, random_count: int = 1500) -> tuple[bytes, ...]:
    """Return the deduplicated, order-stable equivalence corpus."""
    rng = random.Random(seed)
    base = signature_samples() + EDGE_CASES
    items: list[bytes] = []
    for sample in base:
        items.append(sample)
        items.extend(sample[:length] for length in range(len(sample)))
        items.extend(sample + padding for padding in _PADDING)
        items.extend(prefix + sample for prefix in (b" ", b"\x00", b"\n"))
        for index in range(min(len(sample), 12)):
            for mask in (0x01, 0x20):
                mutated = bytearray(sample)
                mutated[index] ^= mask
                items.append(bytes(mutated))
    for _ in range(random_count):
        prefix = rng.choice(base)[: rng.randrange(0, 13)]
        tail = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 20)))
        items.append(prefix + tail)
    return tuple(dict.fromkeys(items))
