import base64
import codecs
import gzip
import hashlib
import random
import re
import tempfile
import unittest
import urllib.parse
import zlib
from dataclasses import FrozenInstanceError
from pathlib import Path
from unittest.mock import patch

import dayi.text_stego as engine
from dayi.scanner import get_builtin_flag_pattern
from dayi.text_stego import (
    MAX_AGGREGATE_DECODED_BYTES,
    MAX_DECODE_DEPTH,
    MAX_TOTAL_CANDIDATES,
    analyze_text_input,
    detect_text_bytes,
    escape_unsafe_text,
    read_text_input,
)


CUSTOM_FLAG = "SiberVatan{metin_stego}"
CUSTOM_PATTERN = re.compile(r"SiberVatan\{.*?\}")


def _bits(value: str) -> str:
    return "".join(f"{byte:08b}" for byte in value.encode("utf-8"))


def _analysis(text: str, pattern: re.Pattern = CUSTOM_PATTERN):
    return analyze_text_input(detect_text_bytes(text.encode("utf-8")), pattern)


def _flags(analysis) -> list[str]:
    return [
        flag
        for candidate in analysis.candidates
        for flag in candidate.flags_found
    ]


def _base45(data: bytes) -> str:
    alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
    output = []
    for start in range(0, len(data) - 1, 2):
        number = data[start] * 256 + data[start + 1]
        output += [alphabet[number % 45], alphabet[number // 45 % 45], alphabet[number // 2025]]
    if len(data) % 2:
        output += [alphabet[data[-1] % 45], alphabet[data[-1] // 45]]
    return "".join(output)


def _base58(data: bytes) -> str:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    number, output = int.from_bytes(data, "big"), ""
    while number:
        number, digit = divmod(number, 58)
        output = alphabet[digit] + output
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + output


def _quoted_printable(data: bytes, *, break_after: int = 0) -> str:
    escaped = [f"={byte:02X}" for byte in data]
    if break_after:
        escaped.insert(break_after, "=\n")
    return "".join(escaped)


def _bacon_stream(value: str) -> str:
    encoded = base64.b32encode(value.encode("utf-8")).decode("ascii").rstrip("=")
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    return "".join(f"{alphabet.index(character):05b}" for character in encoded)


class TextInputDetectionTests(unittest.TestCase):
    def test_supported_unicode_encodings_are_detected_from_bytes(self) -> None:
        samples = (
            (CUSTOM_FLAG.encode("ascii"), "ascii"),
            (CUSTOM_FLAG.encode("utf-8-sig"), "utf-8-bom"),
            (b"\xff\xfe" + CUSTOM_FLAG.encode("utf-16-le"), "utf-16-le-bom"),
            (b"\xfe\xff" + CUSTOM_FLAG.encode("utf-16-be"), "utf-16-be-bom"),
            (b"\xff\xfe\x00\x00" + CUSTOM_FLAG.encode("utf-32-le"), "utf-32-le-bom"),
            (b"\x00\x00\xfe\xff" + CUSTOM_FLAG.encode("utf-32-be"), "utf-32-be-bom"),
            (CUSTOM_FLAG.encode("utf-16-le"), "utf-16-le"),
            (CUSTOM_FLAG.encode("utf-16-be"), "utf-16-be"),
            (CUSTOM_FLAG.encode("utf-32-le"), "utf-32-le"),
            (CUSTOM_FLAG.encode("utf-32-be"), "utf-32-be"),
            ("SiberVatan{utf8_ç}".encode("utf-8"), "utf-8"),
        )
        for data, expected in samples:
            with self.subTest(encoding=expected):
                detected = detect_text_bytes(data)
                self.assertEqual(detected.classification, "probable-text")
                self.assertEqual(detected.encoding, expected)
                self.assertIn("SiberVatan{", detected.text)

    def test_latin1_is_only_used_for_textlike_data(self) -> None:
        latin = detect_text_bytes("café résumé metni".encode("latin-1"))
        binary = detect_text_bytes(b"\xff" * 128)

        self.assertEqual(latin.encoding, "latin-1")
        self.assertEqual(latin.classification, "probable-text")
        self.assertEqual(binary.classification, "binary")

    def test_binary_with_printable_fragment_is_not_probable_text(self) -> None:
        detected = detect_text_bytes(
            b"\x89PNG\r\n\x1a\n\x00\xff" + b"visible-fragment" + b"\x00\xff" * 40
        )
        self.assertNotEqual(detected.classification, "probable-text")

        fragments = detect_text_bytes(
            b"\x81\x82\x83" * 20 + b"visible ordinary text fragment " * 3
        )
        self.assertEqual(fragments.classification, "text-fragments")

    def test_source_and_character_limits_are_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir, patch.object(
            engine, "MAX_SOURCE_BYTES", 64
        ), patch.object(engine, "MAX_DECODED_CHARACTERS", 32):
            source = Path(tmpdir) / "large.txt"
            source.write_bytes(b"A" * 100)
            detected = read_text_input(source)

        self.assertEqual(len(detected.raw_bytes), 64)
        self.assertEqual(len(detected.text), 32)
        self.assertTrue(detected.truncated)


class BaconDecoderTests(unittest.TestCase):
    def test_literal_ab_lowercase_and_binary_variants(self) -> None:
        bitstream = _bacon_stream(CUSTOM_FLAG)
        variants = (
            "".join("A" if bit == "0" else "B" for bit in bitstream),
            "".join("a" if bit == "0" else "b" for bit in bitstream),
            bitstream,
        )
        for text in variants:
            with self.subTest(sample=text[:8]):
                analysis = _analysis(text)
                self.assertIn(CUSTOM_FLAG, _flags(analysis))
                self.assertTrue(any(candidate.decoder.startswith("bacon") for candidate in analysis.candidates))

    def test_uppercase_lowercase_pattern_decodes(self) -> None:
        bitstream = _bacon_stream(CUSTOM_FLAG)
        cover = "".join("x" if bit == "0" else "X" for bit in bitstream)
        analysis = _analysis(cover)

        self.assertIn(CUSTOM_FLAG, _flags(analysis))
        self.assertTrue(any("letter-case" in candidate.variant for candidate in analysis.candidates))

    def test_two_symbol_and_two_word_classes_are_bounded(self) -> None:
        bitstream = _bacon_stream(CUSTOM_FLAG)
        symbol_text = "".join("." if bit == "0" else "-" for bit in bitstream)
        word_text = " ".join("alpha" if bit == "0" else "beta" for bit in bitstream)

        self.assertIn(CUSTOM_FLAG, _flags(_analysis(symbol_text)))
        self.assertIn(CUSTOM_FLAG, _flags(_analysis(word_text)))

    def test_repeated_bacon_noise_is_not_a_confirmed_or_high_candidate(self) -> None:
        analysis = _analysis("AB" * 100)

        self.assertEqual(_flags(analysis), [])
        self.assertFalse(any(candidate.confidence == "high" for candidate in analysis.candidates))


class WhitespaceAndUnicodeDecoderTests(unittest.TestCase):
    def test_space_tab_stream_and_trailing_whitespace_decode(self) -> None:
        bitstream = _bits(CUSTOM_FLAG)
        raw_stream = "".join(" " if bit == "0" else "\t" for bit in bitstream)
        trailing = "\n".join(
            f"line{index}" + (" " if bit == "0" else "\t")
            for index, bit in enumerate(bitstream)
        )

        self.assertIn(CUSTOM_FLAG, _flags(_analysis(raw_stream)))
        trailing_analysis = _analysis(trailing)
        self.assertIn(CUSTOM_FLAG, _flags(trailing_analysis))
        self.assertTrue(any("trailing-space-vs-tab" in candidate.variant for candidate in trailing_analysis.candidates))

    def test_reversed_whitespace_payload_uses_recursive_reverse(self) -> None:
        bitstream = _bits(CUSTOM_FLAG[::-1])
        text = "".join(" " if bit == "0" else "\t" for bit in bitstream)
        analysis = _analysis(text)

        self.assertIn(CUSTOM_FLAG, _flags(analysis))
        self.assertTrue(any(candidate.decoder.endswith(">reverse") for candidate in analysis.candidates if candidate.flags_found))

    def test_zero_width_binary_and_swapped_mapping_decode(self) -> None:
        payload = base64.b64encode(CUSTOM_FLAG.encode("utf-8")).decode("ascii")
        bitstream = _bits(payload)
        normal = "cover:" + "".join("\u200b" if bit == "0" else "\u200c" for bit in bitstream)
        swapped = "cover:" + "".join("\u200c" if bit == "0" else "\u200b" for bit in bitstream)

        for text in (normal, swapped):
            analysis = _analysis(text)
            self.assertIn(CUSTOM_FLAG, _flags(analysis))
            self.assertTrue(any(candidate.decoder == "zero_width>binary>base64" for candidate in analysis.candidates if candidate.flags_found))

    def test_homoglyph_latin_cyrillic_stream_decodes(self) -> None:
        text = "".join("a" if bit == "0" else "а" for bit in _bits(CUSTOM_FLAG))
        analysis = _analysis(text)

        self.assertIn(CUSTOM_FLAG, _flags(analysis))
        self.assertTrue(any(candidate.decoder.startswith("homoglyph>binary") for candidate in analysis.candidates if candidate.flags_found))

    def test_fullwidth_ascii_stream_decodes(self) -> None:
        text = "".join("A" if bit == "0" else "Ａ" for bit in _bits(CUSTOM_FLAG))
        analysis = _analysis(text)

        self.assertIn(CUSTOM_FLAG, _flags(analysis))
        self.assertTrue(any("ascii-vs-fullwidth" in candidate.variant for candidate in analysis.candidates if candidate.flags_found))

    def test_legitimate_cyrillic_and_bidi_without_payload_stay_unconfirmed(self) -> None:
        cyrillic = _analysis("Это обычный русский текст без скрытого сообщения.")
        bidi = _analysis("ordinary\u202etext\u202c without a hidden payload")

        self.assertEqual(_flags(cyrillic), [])
        self.assertFalse(any(candidate.decoder.startswith("homoglyph") for candidate in cyrillic.candidates))
        self.assertEqual(_flags(bidi), [])
        self.assertFalse(any(candidate.confidence == "high" for candidate in bidi.candidates))


class StructuralAndCommonDecoderTests(unittest.TestCase):
    def test_line_first_and_last_character_acrostics(self) -> None:
        first = "\n".join(character + " ordinary line" for character in CUSTOM_FLAG)
        last = "\n".join("ordinary line " + character for character in CUSTOM_FLAG)

        first_analysis = _analysis(first)
        last_analysis = _analysis(last)
        self.assertIn(CUSTOM_FLAG, _flags(first_analysis))
        self.assertIn(CUSTOM_FLAG, _flags(last_analysis))
        self.assertTrue(any("line-first-character" in candidate.decoder for candidate in first_analysis.candidates if candidate.flags_found))
        self.assertTrue(any("line-last-character" in candidate.decoder for candidate in last_analysis.candidates if candidate.flags_found))

    def test_uppercase_anomaly_uses_active_pattern(self) -> None:
        pattern = re.compile(r"HIDDEN")
        text = " ".join(f"ordinary{character}" for character in "HIDDEN") + " lowercase cover words"
        analysis = _analysis(text, pattern)

        self.assertIn("HIDDEN", _flags(analysis))
        self.assertTrue(any("uppercase" in candidate.decoder for candidate in analysis.candidates if candidate.flags_found))

    def test_nested_base64_and_acrostic_hex_chains(self) -> None:
        nested = base64.b64encode(base64.b64encode(CUSTOM_FLAG.encode("utf-8"))).decode("ascii")
        nested_analysis = _analysis(nested)
        hexadecimal = CUSTOM_FLAG.encode("utf-8").hex()
        acrostic = "\n".join(character + " filler" for character in hexadecimal)
        acrostic_analysis = _analysis(acrostic)

        self.assertIn(CUSTOM_FLAG, _flags(nested_analysis))
        self.assertTrue(any(candidate.decoder == "base64>base64" for candidate in nested_analysis.candidates if candidate.flags_found))
        self.assertIn(CUSTOM_FLAG, _flags(acrostic_analysis))
        self.assertTrue(any(candidate.decoder.endswith(">hex") for candidate in acrostic_analysis.candidates if candidate.flags_found))

    def test_common_decoder_family_recovers_active_flag(self) -> None:
        def atbash(value: str) -> str:
            return "".join(
                chr(ord("Z") - ord(character) + ord("A"))
                if "A" <= character <= "Z"
                else chr(ord("z") - ord(character) + ord("a"))
                if "a" <= character <= "z"
                else character
                for character in value
            )

        raw = CUSTOM_FLAG.encode("utf-8")
        samples = {
            "reverse": CUSTOM_FLAG[::-1],
            "rot13": codecs.decode(CUSTOM_FLAG, "rot_13"),
            "atbash": atbash(CUSTOM_FLAG),
            "hex": raw.hex(),
            "binary": " ".join(f"{byte:08b}" for byte in raw),
            "octal": " ".join(f"{byte:03o}" for byte in raw),
            "decimal": " ".join(str(byte) for byte in raw),
            "base32": base64.b32encode(raw).decode("ascii"),
            "base64": base64.b64encode(raw).decode("ascii"),
            "base85": base64.b85encode(raw).decode("ascii"),
            "ascii85": base64.a85encode(raw, adobe=True).decode("ascii"),
            "url-percent": urllib.parse.quote(CUSTOM_FLAG, safe=""),
            "html-entity": CUSTOM_FLAG.replace("{", "&#123;").replace("}", "&#125;"),
            "unicode-escape": CUSTOM_FLAG.replace("{", r"\u007b").replace("}", r"\u007d"),
        }
        for decoder, encoded in samples.items():
            with self.subTest(decoder=decoder):
                analysis = _analysis(encoded)
                self.assertIn(CUSTOM_FLAG, _flags(analysis))

    def test_morse_xor_and_magic_gzip_decoding_are_bounded(self) -> None:
        morse_pattern = re.compile(r"HIDDEN")
        morse = ".... .. -.. -.. . -."
        self.assertIn("HIDDEN", _flags(_analysis(morse, morse_pattern)))

        xored = bytes(byte ^ 0x5A for byte in CUSTOM_FLAG.encode("utf-8"))
        xor_analysis = _analysis(xored.hex())
        self.assertIn(CUSTOM_FLAG, _flags(xor_analysis))
        self.assertTrue(any("xor-0x5a" in candidate.decoder for candidate in xor_analysis.candidates if candidate.flags_found))

        compressed = base64.b64encode(gzip.compress(CUSTOM_FLAG.encode("utf-8"))).decode("ascii")
        gzip_analysis = _analysis(compressed)
        self.assertIn(CUSTOM_FLAG, _flags(gzip_analysis))
        self.assertTrue(any(candidate.decoder == "base64>gzip" for candidate in gzip_analysis.candidates if candidate.flags_found))

        zlib_encoded = base64.b64encode(zlib.compress(CUSTOM_FLAG.encode("utf-8"))).decode("ascii")
        zlib_analysis = _analysis(zlib_encoded)
        self.assertIn(CUSTOM_FLAG, _flags(zlib_analysis))
        self.assertTrue(any(candidate.decoder == "base64>zlib" for candidate in zlib_analysis.candidates if candidate.flags_found))

    def test_urlsafe_base64_variant_with_non_ascii_flag(self) -> None:
        flag = "X{𐀿}"
        pattern = re.compile(r"X\{.*?\}")
        encoded = base64.urlsafe_b64encode(flag.encode("utf-8")).decode("ascii")
        self.assertTrue("-" in encoded or "_" in encoded)

        analysis = _analysis(encoded, pattern)
        self.assertIn(flag, _flags(analysis))
        self.assertTrue(any(candidate.decoder == "urlsafe-base64" for candidate in analysis.candidates if candidate.flags_found))


class Base45Tests(unittest.TestCase):
    def test_rfc_9285_examples_decode_and_invalid_strings_are_rejected(self) -> None:
        self.assertEqual(engine._decode_base45("BB8"), b"AB")
        self.assertEqual(engine._decode_base45("%69 VD92EX0"), b"Hello!!")
        self.assertEqual(engine._decode_base45("UJCLQE7W581"), b"base-45")
        self.assertEqual(engine._decode_base45("QED8WEX0"), b"ietf!")
        self.assertEqual(_base45(b"Hello!!"), "%69 VD92EX0")
        for invalid in ("GGW", "BB8GGW", "::", "BB8A", "bb8", "BB8\t", "BB8#"):
            with self.subTest(invalid=invalid):
                self.assertIsNone(engine._decode_base45(invalid))

    def test_single_step_base45_flag_is_one_attributed_match(self) -> None:
        analysis = _analysis(_base45(CUSTOM_FLAG.encode("utf-8")) + "\n")

        self.assertEqual(_flags(analysis), [CUSTOM_FLAG])
        self.assertEqual(
            [candidate.decoder for candidate in analysis.candidates if candidate.flags_found],
            ["base45"],
        )

    def test_overflowing_final_group_rejects_the_whole_candidate(self) -> None:
        valid = _base45(CUSTOM_FLAG.encode("utf-8"))
        for suffix in ("GGW", ":", "::"):
            with self.subTest(suffix=suffix):
                self.assertEqual(_flags(_analysis(valid + suffix + "\n")), [])

    def test_leading_space_is_base45_data(self) -> None:
        encoded = _base45(("bg: " + CUSTOM_FLAG).encode("utf-8"))
        self.assertTrue(encoded.startswith(" "))

        analysis = _analysis(encoded + "\n")

        self.assertEqual(_flags(analysis), [CUSTOM_FLAG])
        self.assertIsNone(engine._decode_base45(encoded.strip()))

    def test_input_over_the_limit_is_rejected_not_truncated(self) -> None:
        def payload(size: int) -> str:
            data = (CUSTOM_FLAG + " ").encode("utf-8")
            return _base45(data + b"x" * (size - len(data)))

        boundary = payload(engine.MAX_BASE45_BYTES)
        self.assertEqual(len(boundary), 4095)
        self.assertEqual(len(engine._decode_base45(boundary)), 2730)
        self.assertEqual(_flags(_analysis(boundary)), [CUSTOM_FLAG])

        oversized = payload(engine.MAX_BASE45_BYTES + 2)
        self.assertGreater(len(oversized), engine.MAX_BASE45_CHARACTERS)
        self.assertIsNone(engine._decode_base45(oversized))
        self.assertEqual(_flags(_analysis(oversized)), [])

    def test_base45_child_does_not_displace_an_existing_decode(self) -> None:
        # Hex, Base64 XOR, reverse, Atbash and 25 rotations fill the child
        # limit; the matching rot25 result must keep its place.
        pattern = re.compile(r"667B67667667")
        self.assertIsNotNone(engine._decode_base45("667C67667667"))

        self.assertEqual(_flags(_analysis("667C67667667", pattern)), ["667B67667667"])

    def test_base45_output_continues_into_base32(self) -> None:
        inner = base64.b32encode(CUSTOM_FLAG.encode("utf-8"))
        analysis = _analysis(_base45(inner))

        self.assertEqual(_flags(analysis), [CUSTOM_FLAG])
        self.assertEqual(
            [candidate.decoder for candidate in analysis.candidates if candidate.flags_found],
            ["base45>base32"],
        )


class Base32hexTests(unittest.TestCase):
    def test_base45_reversed_base32hex_reports_the_full_chain(self) -> None:
        flag = "SiberVatan{ters_ışık}"
        token = base64.b32hexencode(flag.encode("utf-8"))
        self.assertTrue(token.endswith(b"="))
        for inner in (token, token.rstrip(b"=").lower()):
            with self.subTest(inner=inner):
                analysis = _analysis(_base45(inner[::-1]) + "\n")
                self.assertEqual(
                    [(c.decoder, c.flags_found) for c in analysis.candidates if c.flags_found],
                    [("base45>reverse>base32hex", (flag,))],
                )
                self.assertEqual(analysis.limits_reached, ())

    def test_rejects_malformed_tokens_and_nonzero_pad_bits(self) -> None:
        # RFC 4648 section 10: "fo" encodes to CPNG====.
        for token in ("CPNG====", "cpng"):
            self.assertIn(("base32hex", b"fo"), engine._decode_radix_bytes(token))
        for token in ("CPNH====", "CPNH", "CP=NG===", "CPNG===", "CPNG=====", "CPNW", "CPNＧ"):
            with self.subTest(token=token):
                self.assertNotIn("base32hex", dict(engine._decode_radix_bytes(token)))

    def test_rejects_oversize_and_keeps_clean_controls_flag_free(self) -> None:
        boundary = "0" * engine.MAX_BASE32HEX_CHARACTERS
        self.assertIn("base32hex", dict(engine._decode_radix_bytes(boundary)))
        self.assertNotIn("base32hex", dict(engine._decode_radix_bytes(boundary + "00000000")))
        token = base64.b32hexencode(b"ordinary text without a marker")
        self.assertEqual(_flags(_analysis(_base45(token[::-1]))), [])


class Base58Tests(unittest.TestCase):
    def test_bitcoin_alphabet_vectors_and_leading_zero_bytes(self) -> None:
        self.assertEqual(engine._decode_base58("2NEpo7TZRRrLZSi2U"), b"Hello World!")
        self.assertEqual(
            engine._decode_base58("USm3fpXnKG5EUBx2ndxBDMPVciP5hGey2Jh4NDv6gmeo1LkMeiKrLJUUBk6Z"),
            b"The quick brown fox jumps over the lazy dog.",
        )
        self.assertEqual(engine._decode_base58("11233QC4"), b"\x00\x00\x28\x7f\xb4\xcd")
        self.assertEqual(engine._decode_base58("111"), b"\x00\x00\x00")
        self.assertEqual(_base58(b"Hello World!"), "2NEpo7TZRRrLZSi2U")

    def test_any_character_outside_the_alphabet_rejects_the_whole_string(self) -> None:
        valid = _base58(b"Hello World!")
        for invalid in ("0", "O", "I", "l", "+", "/", "=", " ", "ı"):
            with self.subTest(invalid=invalid):
                self.assertIsNone(engine._decode_base58(valid + invalid))
                self.assertIsNone(engine._decode_base58(valid[:5] + invalid + valid[5:]))

    def test_single_step_base58_flag_is_one_attributed_match(self) -> None:
        analysis = _analysis(_base58(CUSTOM_FLAG.encode("utf-8")) + "\n")

        self.assertEqual(_flags(analysis), [CUSTOM_FLAG])
        self.assertEqual(
            [candidate.decoder for candidate in analysis.candidates if candidate.flags_found],
            ["base58"],
        )

    def test_invalid_final_character_gives_no_match(self) -> None:
        valid = _base58(CUSTOM_FLAG.encode("utf-8"))
        for suffix in ("0", "l", "O", "I"):
            with self.subTest(suffix=suffix):
                self.assertEqual(_flags(_analysis(valid + suffix + "\n")), [])

    def test_leading_zero_bytes_are_kept_and_decoded(self) -> None:
        encoded = _base58(b"\x00\x00" + CUSTOM_FLAG.encode("utf-8"))
        self.assertTrue(encoded.startswith("11") and not encoded.startswith("111"))
        self.assertEqual(engine._decode_base58(encoded)[:2], b"\x00\x00")

        self.assertEqual(_flags(_analysis(encoded)), [CUSTOM_FLAG])

    def test_input_and_output_limits_reject_rather_than_truncate(self) -> None:
        self.assertEqual(len(engine._decode_base58("z" * engine.MAX_BASE58_CHARACTERS)), engine.MAX_BASE58_BYTES)
        self.assertIsNone(engine._decode_base58("z" * (engine.MAX_BASE58_CHARACTERS + 1)))
        self.assertEqual(engine._decode_base58("1" * engine.MAX_BASE58_BYTES), b"\x00" * engine.MAX_BASE58_BYTES)
        self.assertIsNone(engine._decode_base58("1" * (engine.MAX_BASE58_BYTES + 1)))

        def payload(filler: int) -> str:
            return _base58((CUSTOM_FLAG + " ").encode("utf-8") + b"x" * filler)

        fits = max(size for size in range(1300, 1500) if len(payload(size)) <= engine.MAX_BASE58_CHARACTERS)
        self.assertEqual(_flags(_analysis(payload(fits))), [CUSTOM_FLAG])
        self.assertGreater(len(payload(fits + 2)), engine.MAX_BASE58_CHARACTERS)
        self.assertEqual(_flags(_analysis(payload(fits + 2))), [])

    def test_base58_output_continues_into_base32(self) -> None:
        inner = base64.b32encode(CUSTOM_FLAG.encode("utf-8"))
        analysis = _analysis(_base58(inner))

        self.assertEqual(_flags(analysis), [CUSTOM_FLAG])
        self.assertEqual(
            [candidate.decoder for candidate in analysis.candidates if candidate.flags_found],
            ["base58>base32"],
        )

    def test_base58_follows_existing_decoders_and_base45(self) -> None:
        decoded = {
            "base58": b"fifth text",
            "base45": b"fourth text",
            "hex": b"first text",
            "base64": b"second text",
        }
        seed = engine._Seed("unused", (), "source", 1, (), "source", {"source"})
        with patch.object(engine, "_decode_radix_bytes", return_value=list(decoded.items())):
            children = engine._common_children(seed, CUSTOM_PATTERN)

        self.assertEqual(
            [decoder for decoder, _text, _variant in children],
            ["hex", "base64", "reverse", "base45", "base58"],
        )

    def test_base58_child_does_not_displace_an_existing_decode(self) -> None:
        pattern = re.compile(r"667B67667667")
        self.assertIsNotNone(engine._decode_base58("667C67667667"))

        self.assertEqual(_flags(_analysis("667C67667667", pattern)), ["667B67667667"])


class QuotedPrintableTests(unittest.TestCase):
    def test_escapes_and_soft_line_breaks_decode(self) -> None:
        self.assertEqual(engine._decode_quoted_printable("=48=65llo"), b"Hello")
        self.assertEqual(engine._decode_quoted_printable("a=3Db"), b"a=b")
        self.assertEqual(engine._decode_quoted_printable("PIR=\nSEC"), b"PIRSEC")
        self.assertEqual(engine._decode_quoted_printable("PIR=\r\nSEC"), b"PIRSEC")
        self.assertEqual(engine._decode_quoted_printable("PIR= \t\nSEC"), b"PIRSEC")
        self.assertEqual(engine._decode_quoted_printable("=C3=BC=\n"), "ü".encode("utf-8"))
        self.assertEqual(engine._decode_quoted_printable("line=\n"), b"line")

    def test_literal_line_end_padding_is_removed_and_escaped_whitespace_kept(self) -> None:
        self.assertEqual(engine._decode_quoted_printable("=48ello \t\r\nworld=21"), b"Hello\r\nworld!")
        self.assertEqual(engine._decode_quoted_printable("=41  \nB=21 "), b"A\nB!")
        self.assertEqual(engine._decode_quoted_printable("a=20\nb=09"), b"a \nb\t")
        self.assertEqual(engine._decode_quoted_printable("a=20 \t\nb"), b"a \nb")

    def test_malformed_sequences_reject_the_whole_candidate(self) -> None:
        for invalid in ("=48=4", "=48=G1", "=48=4g", "=48=4a", "=48= x", "=48=4=\n1", "=48==41", "=48ı"):
            with self.subTest(invalid=invalid):
                self.assertIsNone(engine._decode_quoted_printable(invalid))

    def test_equals_signs_in_ordinary_text_are_not_decoded(self) -> None:
        for text in ("a = b", "x==y", "1+1=2", "E=MC2", "key=value", "no equals at all"):
            with self.subTest(text=text):
                self.assertIsNone(engine._decode_quoted_printable(text))

        analysis = _analysis("Set a = b and x==y, then 1+1=2.\n")
        self.assertFalse(any("quoted-printable" in candidate.decoder for candidate in analysis.candidates))

    def test_single_step_quoted_printable_flag_is_one_attributed_match(self) -> None:
        encoded = _quoted_printable(CUSTOM_FLAG.encode("utf-8"), break_after=10)
        self.assertIn("=\n", encoded)

        analysis = _analysis(encoded + "\n")

        self.assertEqual(_flags(analysis), [CUSTOM_FLAG])
        self.assertEqual(
            [candidate.decoder for candidate in analysis.candidates if candidate.flags_found],
            ["quoted-printable"],
        )

    def test_malformed_escape_after_a_valid_flag_gives_no_match(self) -> None:
        encoded = _quoted_printable(CUSTOM_FLAG.encode("utf-8"), break_after=10)
        for suffix in ("=4", "=G1", "=4a", "= x"):
            with self.subTest(suffix=suffix):
                self.assertEqual(_flags(_analysis(encoded + suffix + "\n")), [])

    def test_quoted_printable_output_continues_into_base64(self) -> None:
        inner = base64.b64encode(CUSTOM_FLAG.encode("utf-8"))
        analysis = _analysis(_quoted_printable(inner, break_after=8))

        self.assertEqual(_flags(analysis), [CUSTOM_FLAG])
        self.assertEqual(
            [candidate.decoder for candidate in analysis.candidates if candidate.flags_found],
            ["quoted-printable>base64"],
        )

    def test_late_radix_decoders_keep_their_priority_at_the_child_limit(self) -> None:
        decoded = {
            "base32hex": b"seventh text",
            "quoted-printable": b"sixth text",
            "base58": b"fifth text",
            "base45": b"fourth text",
            "hex": b"first text",
            "base64": b"second text",
        }
        seed = engine._Seed("unused", (), "source", 1, (), "source", {"source"})
        with patch.object(engine, "_decode_radix_bytes", return_value=list(decoded.items())):
            children = engine._common_children(seed, CUSTOM_PATTERN)
            with patch.object(engine, "MAX_CHILDREN_PER_CANDIDATE", 6):
                limited = engine._common_children(seed, CUSTOM_PATTERN)

        self.assertEqual(
            [decoder for decoder, _text, _variant in children],
            ["hex", "base64", "reverse", "base45", "base58", "quoted-printable", "base32hex"],
        )
        self.assertEqual(limited, children[:-1])


class InvalidUtf8RadixBytesTests(unittest.TestCase):
    # Two bytes that cannot start UTF-8, then the flag; the token needs "-" or "_".
    PREFIX = b"\xfb\xff"

    def test_flag_after_invalid_utf8_bytes_is_one_attributed_match(self) -> None:
        token = base64.urlsafe_b64encode(self.PREFIX + CUSTOM_FLAG.encode("utf-8")).decode("ascii")
        self.assertIn("-", token)

        analysis = _analysis(token.rstrip("=") + "\n")

        self.assertEqual(_flags(analysis), [CUSTOM_FLAG])
        self.assertEqual(
            [(candidate.decoder, candidate.variant) for candidate in analysis.candidates if candidate.flags_found],
            [("urlsafe-base64", "invalid-utf8-flag")],
        )

    def test_invalid_utf8_bytes_without_a_flag_add_no_candidate(self) -> None:
        for data in (
            self.PREFIX + b"SiberVatan{metin_stego",
            self.PREFIX + b"no flag here at all",
            b"\xff" * 24,
        ):
            with self.subTest(data=data):
                self.assertIsNone(engine._flag_bearing_text(data, CUSTOM_PATTERN))
                token = base64.urlsafe_b64encode(b"\xfb" + data).decode("ascii")
                analysis = _analysis(token + "\n")
                self.assertEqual(_flags(analysis), [])
                self.assertFalse(any(c.variant == "invalid-utf8-flag" for c in analysis.candidates))

    def test_random_bytes_add_no_candidate(self) -> None:
        generator = random.Random(4605)
        for _ in range(200):
            data = generator.randbytes(generator.randrange(6, 96))
            token = base64.urlsafe_b64encode(data).decode("ascii")
            seed = engine._Seed(token, (), "source", 0, (), "source", {"source"})
            children = engine._common_children(seed, CUSTOM_PATTERN)
            self.assertFalse(any(variant == "invalid-utf8-flag" for _d, _t, variant in children), token)
            self.assertIsNone(engine._flag_bearing_text(data, CUSTOM_PATTERN))

    def test_valid_utf8_bytes_keep_the_existing_path(self) -> None:
        self.assertIsNone(engine._flag_bearing_text(CUSTOM_FLAG.encode("utf-8"), CUSTOM_PATTERN))
        token = base64.urlsafe_b64encode(b"\xc3\xbc>" + CUSTOM_FLAG.encode("utf-8")).decode("ascii")
        analysis = _analysis(token + "\n")
        self.assertEqual(
            [(candidate.decoder, candidate.variant) for candidate in analysis.candidates if candidate.flags_found],
            [("urlsafe-base64", "bounded-radix")],
        )

    def _builtin_flags(self, data: bytes) -> list[tuple[str, str]]:
        token = base64.urlsafe_b64encode(data).decode("ascii")
        self.assertTrue("-" in token or "_" in token, token)
        analysis = _analysis(token + "\n", get_builtin_flag_pattern())
        return [
            (flag, candidate.decoder)
            for candidate in analysis.candidates
            for flag in candidate.flags_found
        ]

    def test_invalid_bytes_before_an_intact_flag_keep_the_flag(self) -> None:
        self.assertEqual(
            self._builtin_flags(self.PREFIX + b"CTF{alpha_beta}"),
            [("CTF{alpha_beta}", "urlsafe-base64")],
        )

    def test_invalid_byte_inside_a_flag_is_not_reported(self) -> None:
        self.assertEqual(self._builtin_flags(self.PREFIX + b"CTF{alpha\xffbeta}"), [])
        # A sound flag next to a broken one is still found, alone.
        self.assertEqual(
            self._builtin_flags(b"\xfbCTF{decoy\xffx} CTF{real_flag}"),
            [("CTF{real_flag}", "urlsafe-base64")],
        )

    def test_replacement_character_encoded_as_utf8_stays_a_match(self) -> None:
        flag = "CTF{alpha\ufffdbeta}"
        self.assertEqual(
            self._builtin_flags(self.PREFIX + flag.encode("utf-8")),
            [(flag, "urlsafe-base64")],
        )

    def test_many_invalid_bytes_cost_one_flag_scan(self) -> None:
        for data in (b"\xfb" + b"a\xff" * 2000, b"\xfb" + b"a\xff" * 2000 + CUSTOM_FLAG.encode("utf-8")):
            with self.subTest(flag=data.endswith(b"}")), patch.object(
                engine, "_find_flags", wraps=engine._find_flags
            ) as find_flags:
                text = engine._flag_bearing_text(data, CUSTOM_PATTERN)
                self.assertEqual(find_flags.call_count, 1)
                self.assertEqual(text is not None, data.endswith(b"}"))

    def test_fallback_chain_names_only_the_bytes_it_read(self) -> None:
        # Stored gzip keeps the flag bytes verbatim; its expansion is not UTF-8.
        data = gzip.compress(self.PREFIX + CUSTOM_FLAG.encode("utf-8"), compresslevel=0)
        self.assertEqual(engine._bytes_text_with_decoder(data), (None, "gzip"))
        seed = engine._Seed("unused", (), "source", 1, (), "source", {"source"})
        with patch.object(engine, "_decode_radix_bytes", return_value=[("base64", data)]):
            children = engine._common_children(seed, CUSTOM_PATTERN)

        self.assertEqual([(d, v) for d, _t, v in children[:1]], [("base64", "invalid-utf8-flag")])

    def test_size_limit_still_applies(self) -> None:
        oversized = self.PREFIX + CUSTOM_FLAG.encode("utf-8").ljust(engine.MAX_DECODED_BYTES_PER_CANDIDATE, b" ")
        self.assertIsNone(engine._flag_bearing_text(oversized, CUSTOM_PATTERN))


class GhostTextAndSafetyTests(unittest.TestCase):
    def test_null_bytes_and_utf16_direct_decode_find_custom_flag(self) -> None:
        source = detect_text_bytes(CUSTOM_FLAG.encode("utf-16-le"))
        analysis = analyze_text_input(source, CUSTOM_PATTERN)

        self.assertEqual(source.encoding, "utf-16-le")
        self.assertIn(CUSTOM_FLAG, _flags(analysis))

    def test_carriage_return_and_ansi_reconstruction(self) -> None:
        carriage = _analysis("decoy text\r" + CUSTOM_FLAG)
        ansi_hidden = "".join(f"\x1b[31m{character}\x1b[0m" for character in CUSTOM_FLAG)
        ansi = _analysis(ansi_hidden)

        self.assertIn(CUSTOM_FLAG, _flags(carriage))
        self.assertIn(CUSTOM_FLAG, _flags(ansi))
        self.assertTrue(any("carriage-return" in candidate.decoder for candidate in carriage.candidates if candidate.flags_found))
        self.assertTrue(any("ansi-removal" in candidate.decoder for candidate in ansi.candidates if candidate.flags_found))

    def test_backspace_reconstruction_recovers_hidden_text(self) -> None:
        analysis = _analysis("DECOY\b\b\b\b\b" + CUSTOM_FLAG)

        self.assertIn(CUSTOM_FLAG, _flags(analysis))
        self.assertTrue(any("backspace-reconstruction" in candidate.decoder for candidate in analysis.candidates if candidate.flags_found))

    def test_terminal_and_bidi_controls_are_escaped(self) -> None:
        unsafe = "before\x1b[31mred\x1b[0m\u202eafter\rhidden"
        escaped = escape_unsafe_text(unsafe)
        analysis = _analysis(unsafe)

        self.assertNotIn("\x1b", escaped)
        self.assertNotIn("\u202e", escaped)
        self.assertNotIn("\r", escaped)
        self.assertIn("U+202E", escaped)
        self.assertTrue(all("\x1b" not in candidate.value and "\u202e" not in candidate.value for candidate in analysis.candidates))

    def test_ordinary_prose_code_markdown_tabs_and_malformed_encodings_are_noise(self) -> None:
        samples = (
            "This is ordinary prose with several normal words and no hidden payload.",
            "\n".join("    value = value + 1" if index % 2 else "        value += 2" for index in range(24)),
            "Türkçe ve English birlikte kullanılan sıradan çok dilli bir metindir.",
            "# Heading\n\n- ordinary item\n- second item\n\n`inline code`",
            "\tordinary\tcolumns\n\twithout\thidden\tdata",
            "not-base64=== 01012 0xGG 9999 8888",
            "ABAB",
            "".join(
                hashlib.sha256(f"seed-{index}".encode()).hexdigest()
                for index in range(8)
            ),
        )
        for text in samples:
            with self.subTest(text=text[:20]):
                analysis = _analysis(text)
                self.assertEqual(_flags(analysis), [])
                self.assertFalse(any(candidate.confidence == "high" for candidate in analysis.candidates))

    def test_candidate_order_deduplication_and_limits_are_deterministic(self) -> None:
        pathological = ("AB" * 5000) + "\n" + ("ordinary words " * 1000)
        first = _analysis(pathological)
        second = _analysis(pathological)

        self.assertEqual(first.candidates, second.candidates)
        self.assertLessEqual(first.total_generated, MAX_TOTAL_CANDIDATES)
        self.assertLessEqual(first.aggregate_decoded_bytes, MAX_AGGREGATE_DECODED_BYTES)
        self.assertTrue(all(candidate.depth <= MAX_DECODE_DEPTH for candidate in first.candidates))
        self.assertEqual(len({candidate.value for candidate in first.candidates}), len(first.candidates))
        if first.candidates:
            with self.assertRaises(FrozenInstanceError):
                first.candidates[0].score = 999

    def test_analysis_never_uses_network(self) -> None:
        with patch("socket.getaddrinfo") as dns, patch("urllib.request.urlopen") as fetch:
            analysis = _analysis("https://example.org ordinary local text")

        self.assertEqual(_flags(analysis), [])
        dns.assert_not_called()
        fetch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
