"""Opt-in report redaction (--redact) for TXT and JSON reports.

All secret values here are synthetic.
"""
from __future__ import annotations

import asyncio
import contextlib
import copy
import dataclasses
import io
import json
import logging
import os
import tempfile
import unittest
from importlib.resources import files
from pathlib import Path
from unittest.mock import AsyncMock, patch

from jsonschema import Draft202012Validator

from dayi import cli
from dayi.document.model import DocumentFinding
from dayi.forensics import TargetIntegrity
from dayi.image_analysis import OCRFinding, OCRVariant, QRFinding
from dayi.provenance import ArtifactProvenance, ProvenanceObservations
from dayi.redaction import REDACTED, redact_report
from dayi.reporter import (
    FlagConfidence, FlagEvidence, ScanReport, ToolResult, collect_flag_confidence,
    serialize_json_report, write_txt_report,
)
from dayi.scanner import ArtifactFinding


FLAG = "FLAG{t38_shared_value}"
CTFD_TOKEN = "ctfd_t38_synthetic_token_7f3a9c"
WEBHOOK = "https://discord.example.invalid/api/webhooks/1/t38-synthetic-webhook-token"
URL = "https://alice:t38-url-pass@example.test/path?token=t38-query-secret&page=2#t38-fragment"
MASKED_URL = (
    f"https://{REDACTED}@example.test/path?token={REDACTED}&page={REDACTED}#{REDACTED}"
)
PATTERN_SECRETS = (
    "t38-url-pass", "t38-query-secret", "t38-fragment", "t38-doc-key", "t38-ocr-q",
    "t38-qr-secret", "t38-stdout-pass",
)
SECRETS = (CTFD_TOKEN, WEBHOOK, *PATTERN_SECRETS)


def _report() -> ScanReport:
    """One report with each secret type and the flag inside a credential."""
    credential = ArtifactFinding("credential", f"password={FLAG}", "strings")
    url = ArtifactFinding("url", URL, "strings")
    encoded = ArtifactFinding("base64", "cGFzc3dvcmQ9dDM4", "strings", "password=t38-stdout-pass")
    document = DocumentFinding(
        "hidden_text", "vanish", "word/document.xml", "api_key: t38-doc-key", "medium",
        preview="api_key: t38-doc-key",
    )
    ocr = OCRFinding(
        "see https://example.test/?k=t38-ocr-q", "see https://example.test/?k=t38-ocr-q",
        "medium", 80.0, "target", OCRVariant("original"),
        flags_found=(FLAG,), flag_decoder_chains=((FLAG, ()),),
    )
    qr = QRFinding("text", "secret=t38-qr-secret", None, "opencv", "original", "target")
    tool = ToolResult(
        tool_name="strings",
        command=["strings", "-n", "6", f"--note={WEBHOOK}"],
        return_code=0,
        stdout=f"{FLAG}\npassword={FLAG}\npassword=t38-stdout-pass\n{URL}\n",
        stderr=f"token {CTFD_TOKEN} seen\n",
        flags_found=[FLAG],
        elapsed_seconds=0.5,
        stream_flags={"stdout": [FLAG]},
        extracted_flags={"carved.txt": [FLAG]},
        artifacts_found=[credential, url, encoded],
        document_findings=[document],
        ocr_findings=[ocr],
        qr_findings=[qr],
    )
    evidence = FlagEvidence("strings", "strings", "pattern_match", None, "confirmed")
    return ScanReport(
        target_file="sample.bin",
        flag_pattern="FLAG",
        wordlist=None,
        started_at="start",
        finished_at="finish",
        all_flags=[FLAG],
        tool_results=[tool],
        all_artifacts=[credential, url, encoded],
        scan_status="completed",
        plugins_not_run=[],
        target_integrity=TargetIntegrity("metadata_unchanged", "ab" * 32, 10),
        full_scan=False,
        artifact_provenance=ProvenanceObservations((
            ArtifactProvenance(f"work/{CTFD_TOKEN}.bin", "cd" * 32, 4, "binwalk", "carve", "observed", None),
        )),
        flag_confidence={FLAG: FlagConfidence("confirmed", (evidence,))},
    )


def _v3_validator() -> Draft202012Validator:
    schema = json.loads(
        files("dayi").joinpath("schemas", "report-v3.json").read_text(encoding="utf-8")
    )
    return Draft202012Validator(schema)


class RedactReportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.report = _report()
        self.redacted = redact_report(self.report, (CTFD_TOKEN, WEBHOOK))
        self.data = json.loads(serialize_json_report(self.redacted))

    def test_secrets_are_absent_from_redacted_json_and_txt(self) -> None:
        text = serialize_json_report(self.redacted)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "r.txt"
            write_txt_report(self.redacted, path)
            txt = path.read_text(encoding="utf-8")
        for output in (text, txt):
            # Report positions only, never the values.
            leaked = [index for index, secret in enumerate(SECRETS) if secret in output]
            self.assertEqual(leaked, [])
            self.assertIn(REDACTED, output)
            self.assertIn(FLAG, output)

    def test_secrets_are_present_without_redaction(self) -> None:
        text = serialize_json_report(self.report)
        for secret in SECRETS:
            self.assertIn(secret, text)

    def test_flags_are_kept_in_every_flag_field(self) -> None:
        data = self.data
        tool = data["tool_results"][0]
        self.assertEqual(data["all_flags_found"], [FLAG])
        self.assertEqual(data["flag_attribution"], {FLAG: ["strings"]})
        self.assertEqual(list(data["flag_confidence"]), [FLAG])
        self.assertEqual(tool["flags_found"], [FLAG])
        self.assertEqual(tool["stream_flags"], {"stdout": [FLAG]})
        self.assertEqual(tool["extracted_flags"], {"carved.txt": [FLAG]})
        self.assertEqual(tool["ocr_findings"][0]["flags_found"], [FLAG])
        self.assertEqual(tool["ocr_findings"][0]["flag_decoder_chains"][0]["flag"], FLAG)
        # A flag outside a secret pattern stays readable in tool output.
        self.assertEqual(tool["stdout"].splitlines()[0], FLAG)

    def test_flag_inside_a_credential_is_masked_there_only(self) -> None:
        tool = self.data["tool_results"][0]
        self.assertEqual(tool["artifacts_found"][0]["preview"], f"password={REDACTED}")
        self.assertEqual(self.data["artifacts_found"][0]["preview"], f"password={REDACTED}")
        self.assertEqual(tool["stdout"].splitlines()[1], f"password={REDACTED}")
        self.assertEqual(self.data["all_flags_found"], [FLAG])

    def test_each_secret_type_is_masked_in_place(self) -> None:
        tool = self.data["tool_results"][0]
        self.assertEqual(tool["artifacts_found"][1]["preview"], MASKED_URL)
        self.assertEqual(tool["artifacts_found"][2]["decoded_preview"], f"password={REDACTED}")
        self.assertEqual(tool["artifacts_found"][2]["preview"], "cGFzc3dvcmQ9dDM4")
        self.assertEqual(tool["document_findings"][0]["preview"], f"api_key: {REDACTED}")
        self.assertEqual(tool["document_findings"][0]["value"], f"api_key: {REDACTED}")
        self.assertEqual(
            tool["ocr_findings"][0]["text"], f"see https://example.test/?k={REDACTED}"
        )
        self.assertEqual(tool["qr_findings"][0]["payload_text"], f"secret={REDACTED}")
        self.assertEqual(tool["stderr"], f"token {REDACTED} seen\n")
        self.assertEqual(tool["command"][-1], f"--note={REDACTED}")
        self.assertEqual(tool["stdout"].splitlines()[3], MASKED_URL)
        path = self.data["artifact_provenance"]["artifacts"][0]["path"]
        self.assertEqual(path, f"work/{REDACTED}.bin")

    def test_schema_confidence_and_provenance_are_preserved(self) -> None:
        original = json.loads(serialize_json_report(self.report))
        _v3_validator().validate(self.data)
        self.assertEqual(self.data["schema_version"], original["schema_version"])
        self.assertEqual(self.data["flag_confidence"], original["flag_confidence"])

        def shape(value):
            if isinstance(value, dict):
                return {key: shape(item) for key, item in value.items()
                        if key not in ("flag_confidence",)}
            if isinstance(value, list):
                return [shape(item) for item in value]
            return type(value).__name__

        self.assertEqual(shape(self.data), shape(original))
        for key in ("normalized_confidence", "confidence", "source", "tool"):
            self.assertEqual(
                _values(self.data, key), _values(original, key), key,
            )
        before = original["artifact_provenance"]["artifacts"][0]
        after = self.data["artifact_provenance"]["artifacts"][0]
        self.assertEqual({k: v for k, v in after.items() if k != "path"},
                         {k: v for k, v in before.items() if k != "path"})
        self.assertEqual(self.data["meta"]["target_integrity"], original["meta"]["target_integrity"])

    def test_original_report_is_not_mutated(self) -> None:
        report = _report()
        snapshot = copy.deepcopy(report)
        redacted = redact_report(report, (CTFD_TOKEN, WEBHOOK))
        serialize_json_report(redacted)
        self.assertEqual(report, snapshot)
        self.assertIsNot(redacted.tool_results[0], report.tool_results[0])
        self.assertIn(CTFD_TOKEN, serialize_json_report(report))

    def test_short_configured_values_are_masked_in_report_data_only(self) -> None:
        # "ed" also occurs in the flag and in schema enums such as
        # "completed", "observed" and "metadata_unchanged".
        data = json.loads(serialize_json_report(redact_report(_report(), ("ed",))))
        _v3_validator().validate(data)
        original = json.loads(serialize_json_report(_report()))
        tool = data["tool_results"][0]
        # Flags inside tool output are not flag fields.
        self.assertEqual(tool["stdout"].splitlines()[0], f"FLAG{{t38_shar{REDACTED}_value}}")
        self.assertEqual(data["scan_status"], "completed")
        self.assertEqual(data["meta"]["target_integrity"], original["meta"]["target_integrity"])
        self.assertEqual(data["artifact_provenance"]["artifacts"][0]["status"], "observed")
        self.assertEqual(data["flag_confidence"], original["flag_confidence"])
        self.assertEqual(data["all_flags_found"], [FLAG])
        self.assertEqual(tool["flags_found"], [FLAG])
        self.assertEqual(data["flag_attribution"], original["flag_attribution"])
        self.assertEqual(sorted(data), sorted(original))
        self.assertEqual(sorted(tool), sorted(original["tool_results"][0]))

    def test_empty_configuration_masks_patterns_only(self) -> None:
        unconfigured = serialize_json_report(redact_report(_report()))
        for configured in (("",), ("", "   "), ()):
            with self.subTest(configured=configured):
                self.assertEqual(
                    serialize_json_report(redact_report(_report(), configured)), unconfigured,
                )
        self.assertIn(CTFD_TOKEN, unconfigured)
        self.assertNotIn("t38-query-secret", unconfigured)

    def test_overlapping_configured_values_leave_no_fragment(self) -> None:
        report = _report()
        report.tool_results[0].stderr = "a abcXYZdef b XYZ c"
        for secrets in (("abcXYZ", "XYZdef"), ("XYZ", "abcXYZdef"), ("XYZdef", "abcXYZ")):
            with self.subTest(secrets=secrets):
                masked = redact_report(report, secrets).tool_results[0].stderr
                self.assertEqual(masked, f"a {REDACTED} b {REDACTED} c" if "XYZ" in secrets
                                 else f"a {REDACTED} b XYZ c")

    def test_configured_value_inside_a_key_or_scheme_does_not_hide_secrets(self) -> None:
        report = _report()
        report.tool_results[0].stderr = (
            "password=hunter2-demo\nhttps://u:pw-demo@example.test/?q=query-demo#frag-demo\n"
        )
        for configured in (("pass",), ("https",), ("pass", "https")):
            with self.subTest(configured=configured):
                stderr = redact_report(report, configured).tool_results[0].stderr
                for value in ("hunter2-demo", "pw-demo", "query-demo", "frag-demo"):
                    self.assertNotIn(value, stderr)

    def test_many_short_matches_use_bounded_memory(self) -> None:
        import tracemalloc

        report = ScanReport("t", "p", None, "s", "e", [], [
            ToolResult("strings", [], 0, "ab" * 1_000_000, "", [], 0.1),
        ])
        tracemalloc.start()
        try:
            redacted = redact_report(report, ("a",))
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual(redacted.tool_results[0].stdout, f"{REDACTED}b" * 1_000_000)
        # The masked output alone is about 11 MB; one stored span per match
        # would add well over 100 MB.
        self.assertLess(peak, 64 * 1024 * 1024)

    def test_masked_source_names_that_collide_keep_every_entry(self) -> None:
        report = _report()
        report.tool_results[0].extracted_flags = {
            "archive.zip!/q7.txt": ["FLAG{one}"], "archive.zip!/q7q7.txt": ["FLAG{two}"],
        }
        report.all_flags = ["FLAG{one}", "FLAG{two}"]
        report.tool_results[0].flags_found = ["FLAG{one}", "FLAG{two}"]
        report.tool_results[0].stream_flags = {}
        report.flag_confidence = collect_flag_confidence(report.tool_results, report.all_flags)
        redacted = redact_report(report, ("q7",))
        flags = redacted.tool_results[0].extracted_flags
        self.assertEqual(sorted(flags.values()), [["FLAG{one}"], ["FLAG{two}"]])
        self.assertEqual(len(flags), 2)
        self.assertTrue(all("q7" not in name for name in flags))
        assert redacted.flag_confidence is not None
        for flag in ("FLAG{one}", "FLAG{two}"):
            (evidence,) = redacted.flag_confidence[flag].evidence
            self.assertEqual(flags[evidence.source], [flag])

    def test_user_info_with_an_apostrophe_is_masked_bare_and_quoted(self) -> None:
        report = _report()
        report.tool_results[0].stderr = (
            "https://alice:pa'ss@example.test/a\n'https://bob:se'cret@example.test/b'\n"
            "'https://example.test/c?q=v1'\n"
        )
        stderr = redact_report(report).tool_results[0].stderr
        self.assertEqual(stderr, (
            f"https://{REDACTED}@example.test/a\n'https://{REDACTED}@example.test/b'\n"
            f"'https://example.test/c?q={REDACTED}'\n"
        ))

    def test_apostrophes_in_query_and_fragment_do_not_end_the_url(self) -> None:
        report = _report()
        report.tool_results[0].stderr = (
            "https://example.test/?q=it's&token=tok-demo#frag-demo\n"
            "'https://example.test/?q=it's&token=tok-demo#frag-demo'\n"
            "'https://example.test/?a=v-demo', next\n"
        )
        stderr = redact_report(report).tool_results[0].stderr
        masked = f"https://example.test/?q={REDACTED}&token={REDACTED}#{REDACTED}"
        self.assertEqual(stderr, (
            f"{masked}\n'{masked}'\n'https://example.test/?a={REDACTED}', next\n"
        ))

    def test_adjacent_urls_are_masked_separately(self) -> None:
        report = _report()
        report.tool_results[0].stderr = (
            "'https://public.test/','https://alice:pw-demo@example.test/'\n"
            "https://public.test/,https://bob:pw2-demo@example.test/;https://c:pw3-demo@x.test\n"
            "'https://a.test/?q=it's&t=t-demo')https://d:pw4-demo@x.test\n"
            "https://x.test/?u=https://y.test/&k=k-demo\n"
        )
        stderr = redact_report(report).tool_results[0].stderr
        self.assertEqual(stderr, (
            f"'https://public.test/','https://{REDACTED}@example.test/'\n"
            f"https://public.test/,https://{REDACTED}@example.test/;https://{REDACTED}@x.test\n"
            f"'https://a.test/?q={REDACTED}&t={REDACTED}\n"
            f"https://x.test/?u={REDACTED}&k={REDACTED}\n"
        ))

    def test_query_masking_runs_to_the_end_of_the_url_text(self) -> None:
        report = _report()
        report.tool_results[0].stderr = (
            "'https://example.test/?q=rock')roll&token=tok-demo#frag-demo'\n"
            "'https://example.test/?q=a,https://cdn.test/item&token=tok2-demo'\n"
            "'https://example.test/?q=a,https://alice:pw-demo@cdn.test/i&t=t-demo'\n"
            "'https://a.test/?x=x-demo','https://b.test/?y=y-demo'\n"
            "https://public.test:8443,https://example.test/ ok\n"
        )
        stderr = redact_report(report).tool_results[0].stderr
        self.assertEqual(stderr, (
            f"'https://example.test/?q={REDACTED}&token={REDACTED}#{REDACTED}'\n"
            f"'https://example.test/?q={REDACTED}&token={REDACTED}'\n"
            f"'https://example.test/?q={REDACTED}&t={REDACTED}'\n"
            f"'https://a.test/?x={REDACTED}'\n"
            "https://public.test:8443,https://example.test/ ok\n"
        ))

    def test_empty_credential_value_leaves_the_next_key_detectable(self) -> None:
        report = _report()
        report.tool_results[0].stderr = (
            'password=\napi_key: "k-demo"\nsecret = \npwd:\u00a0nbsp-demo\nkey=\u2028key=ls-demo\n'
        )
        stderr = redact_report(report).tool_results[0].stderr
        self.assertEqual(stderr, (
            f"password=\napi_key: {REDACTED}\nsecret = \npwd:\u00a0{REDACTED}\n"
            f"key=\u2028key={REDACTED}\n"
        ))

    def test_configured_secret_in_a_credential_hint_key_is_masked(self) -> None:
        report = _report()
        tool = report.tool_results[0]
        tool.artifacts_found[0] = dataclasses.replace(tool.artifacts_found[0], preview="secret=v-demo")
        masked = redact_report(report, ("secret",)).tool_results[0].artifacts_found[0].preview
        self.assertEqual(masked, f"{REDACTED}={REDACTED}")
        masked = redact_report(report).tool_results[0].artifacts_found[0].preview
        self.assertEqual(masked, f"secret={REDACTED}")

    def test_escaped_quotes_stay_inside_credential_values(self) -> None:
        report = _report()
        report.tool_results[0].stderr = (
            'password="ab\\"cd-demo" next\n'
            "secret='ef\\'gh-demo' next\n"
        )
        stderr = redact_report(report).tool_results[0].stderr
        self.assertNotIn("cd-demo", stderr)
        self.assertNotIn("gh-demo", stderr)
        self.assertEqual(stderr, f"password={REDACTED} next\nsecret={REDACTED} next\n")

    def test_url_cut_by_the_subprocess_output_limit_is_masked(self) -> None:
        marker = "\n... [subprocess stdout truncated at 10485760 bytes] ..."
        report = _report()
        report.tool_results[0].stdout = "x https://alice:partial-sec" + marker
        report.tool_results[0].stderr = "x https://example.test\nend https://example.test"
        tool = redact_report(report).tool_results[0]
        self.assertEqual(tool.stdout, f"x https://{REDACTED}" + marker)
        self.assertEqual(tool.stderr, "x https://example.test\nend https://example.test")
        report.tool_results[0].stdout = "x https://alice:pa'se" + marker
        self.assertEqual(
            redact_report(report).tool_results[0].stdout, f"x https://{REDACTED}" + marker,
        )
        report.tool_results[0].stdout = "x https://alice:pw)))" + marker
        self.assertEqual(
            redact_report(report).tool_results[0].stdout, f"x https://{REDACTED}" + marker,
        )
        for cut, masked in (
            ("x https://example.test/?token=demo)))", f"x https://example.test/?token={REDACTED}"),
            ("x https://example.test/#demo)))", f"x https://example.test/#{REDACTED}"),
        ):
            report.tool_results[0].stdout = cut + marker
            self.assertEqual(redact_report(report).tool_results[0].stdout, masked + marker)
        report.tool_results[0].stdout = "see (https://example.test/?q=v)."
        self.assertEqual(
            redact_report(report).tool_results[0].stdout, f"see (https://example.test/?q={REDACTED}).",
        )

    def test_shortened_preview_inside_user_info_is_masked(self) -> None:
        report = _report()
        tool = report.tool_results[0]
        url, encoded = tool.artifacts_found[1], tool.artifacts_found[2]
        tool.artifacts_found[1] = dataclasses.replace(url, preview="seen https://alice:partial-se…")
        tool.artifacts_found[2] = dataclasses.replace(encoded, decoded_preview="seen https://alic…")
        tool.qr_findings[0] = dataclasses.replace(
            tool.qr_findings[0], payload_text="https://alice:pa'rtial",
        )
        redacted = redact_report(report).tool_results[0]
        self.assertEqual(redacted.artifacts_found[1].preview, f"seen https://{REDACTED}")
        self.assertEqual(redacted.artifacts_found[2].decoded_preview, f"seen https://{REDACTED}")
        self.assertEqual(redacted.qr_findings[0].payload_text, f"https://{REDACTED}")
        tool.artifacts_found[2] = dataclasses.replace(
            encoded, decoded_preview="seen https://ali'" + "a" * 20 + "…",
        )
        redacted = redact_report(report).tool_results[0]
        self.assertEqual(redacted.artifacts_found[2].decoded_preview, f"seen https://{REDACTED}")

    def test_unmarked_cut_after_the_colon_is_masked(self) -> None:
        report = _report()
        tool = report.tool_results[0]
        for text in ("https://alice:123456", "https://alice:", "x http://localhost:8080"):
            with self.subTest(position=len(text)):
                tool.qr_findings[0] = dataclasses.replace(tool.qr_findings[0], payload_text=text)
                masked = redact_report(report).tool_results[0].qr_findings[0].payload_text
                self.assertEqual(masked, text.partition("//")[0] + f"//{REDACTED}")

    def test_valid_host_and_port_stay_visible(self) -> None:
        report = _report()
        tool = report.tool_results[0]
        text = (
            "https://example.test https://example.test:8443/x http://[2001:db8::1]:80/ end"
            " http://[2001:db8::1] https://example.test"
        )
        tool.qr_findings[0] = dataclasses.replace(tool.qr_findings[0], payload_text=text)
        tool.stdout = "see https://example.test…\nhttps://example.test"
        redacted = redact_report(report).tool_results[0]
        self.assertEqual(redacted.qr_findings[0].payload_text, text)
        self.assertEqual(redacted.stdout, "see https://example.test…\nhttps://example.test")

    def test_large_query_is_parsed_without_copying_each_parameter(self) -> None:
        import tracemalloc

        text = "https://example.test/?" + "a=&" * 700_000
        report = ScanReport("t", "p", None, "s", "e", [], [
            ToolResult("strings", [], 0, text, "", [], 0.1),
        ])
        tracemalloc.start()
        try:
            redacted = redact_report(report)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual(redacted.tool_results[0].stdout, text)
        self.assertLess(peak, 16 * 1024 * 1024)

    def test_adjacent_urls_and_escaped_values_scan_in_linear_time_and_memory(self) -> None:
        import time
        import tracemalloc

        texts = (
            "https://" + ",https://" * 25_000,
            "'https://a" * 25_000,
            "'https://a')" * 20_000,
            'password="' + "\\a" * 100_000,
        )
        for index, text in enumerate(texts):
            with self.subTest(case=index):
                report = ScanReport("t", "p", None, "s", "e", [], [
                    ToolResult("strings", [], 0, text, "", [], 0.1),
                ])
                tracemalloc.start()
                started = time.perf_counter()
                try:
                    redact_report(report)
                    peak = tracemalloc.get_traced_memory()[1]
                finally:
                    tracemalloc.stop()
                # Quadratic scanning took about 10 s on these inputs and the
                # repeated-group pattern needed about 19 MB for the last one.
                self.assertLess(time.perf_counter() - started, 5)
                self.assertLess(peak, 8 * 1024 * 1024)

    def test_configured_value_equal_to_the_flag_stays_in_flag_fields(self) -> None:
        data = json.loads(serialize_json_report(redact_report(_report(), (FLAG,))))
        self.assertEqual(data["all_flags_found"], [FLAG])
        self.assertEqual(data["tool_results"][0]["flags_found"], [FLAG])
        self.assertNotIn(FLAG, data["tool_results"][0]["stdout"])

    def test_second_unredacted_output_uses_original_results(self) -> None:
        report = _report()
        with tempfile.TemporaryDirectory() as tmp:
            before_txt, after_txt = Path(tmp) / "before.txt", Path(tmp) / "after.txt"
            write_txt_report(report, before_txt)
            before_json = serialize_json_report(report)
            redacted_json = serialize_json_report(redact_report(report, (CTFD_TOKEN, WEBHOOK)))
            write_txt_report(redact_report(report, (CTFD_TOKEN,)), Path(tmp) / "masked.txt")
            write_txt_report(report, after_txt)
            self.assertEqual(serialize_json_report(report), before_json)
            self.assertEqual(after_txt.read_bytes(), before_txt.read_bytes())
        self.assertNotIn(CTFD_TOKEN, redacted_json)
        self.assertIn(CTFD_TOKEN, before_json)

    def test_secret_spanning_the_truncation_limit_is_masked(self) -> None:
        report = _report()
        # The reporter keeps the first and last 2,048 characters; the token
        # starts six characters before the end of the kept head.
        report.tool_results[0].stdout = "x" * 2042 + CTFD_TOKEN + "y" * 5000
        plain = json.loads(serialize_json_report(report))
        self.assertIn(CTFD_TOKEN[:6], plain["tool_results"][0]["stdout"])
        self.assertNotIn(CTFD_TOKEN, plain["tool_results"][0]["stdout"])
        data = json.loads(serialize_json_report(redact_report(report, (CTFD_TOKEN,))))
        self.assertNotIn(CTFD_TOKEN[:6], data["tool_results"][0]["stdout"])


def _values(value, key):
    found = []
    if isinstance(value, dict):
        for name, item in value.items():
            if name == key and not isinstance(item, (dict, list)):
                found.append(item)
            found.extend(_values(item, key))
    elif isinstance(value, list):
        for item in value:
            found.extend(_values(item, key))
    return found


class RedactCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.work = Path(self._tmp.name)
        cwd = os.getcwd()
        os.chdir(self.work)
        self.addCleanup(os.chdir, cwd)
        env = patch.dict(os.environ, {
            "DAYI_CTFD_TOKEN": CTFD_TOKEN, "DAYI_DISCORD_WEBHOOK_URL": WEBHOOK,
        })
        env.start()
        self.addCleanup(env.stop)
        logger = logging.getLogger("dayi")
        saved = (list(logger.handlers), logger.level, logger.propagate)
        # Detach handlers owned by other fixtures so the CLI's logger setup
        # cannot close them; they are reattached afterwards.
        for handler in saved[0]:
            logger.removeHandler(handler)
        self.addCleanup(self._restore, *saved)

    @staticmethod
    def _restore(handlers, level, propagate) -> None:
        logger = logging.getLogger("dayi")
        for handler in list(logger.handlers):
            logger.removeHandler(handler)
            handler.close()
        for handler in handlers:
            logger.addHandler(handler)
        logger.setLevel(level)
        logger.propagate = propagate

    def _run(self, *argv: str, report: ScanReport | None = None) -> tuple[int, str, ScanReport]:
        report = report or _report()
        args = cli.parse_cli_args(["scan", "sample.bin", *argv])
        stdout = io.StringIO()
        with patch("dayi.cli._run_analysis", new=AsyncMock(return_value=(report, 0))), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(io.StringIO()):
            code = asyncio.run(cli.async_main(args))
        return code, stdout.getvalue(), report

    def assert_no_secrets(self, text: str) -> None:
        leaked = [index for index, secret in enumerate(SECRETS) if secret in text]
        self.assertEqual(leaked, [])

    def test_json_stdout_is_redacted(self) -> None:
        code, out, _ = self._run("--redact", "--format", "json", "-o", "-")
        self.assertEqual(code, 0)
        self.assert_no_secrets(out)
        self.assertEqual(json.loads(out)["all_flags_found"], [FLAG])

    def test_json_and_txt_files_are_redacted(self) -> None:
        for fmt in ("json", "txt"):
            with self.subTest(fmt=fmt):
                code, _, _ = self._run("--redact", "--format", fmt, "-o", "r")
                self.assertEqual(code, 0)
                text = (self.work / f"r.{fmt}").read_text(encoding="utf-8")
                self.assert_no_secrets(text)
                self.assertIn(FLAG, text)

    def test_short_cli_secret_is_masked_and_json_stays_one_document(self) -> None:
        report = _report()
        report.tool_results[0].stderr = "pin q7 used"
        code, out, _ = self._run(
            "--redact", "--format", "json", "-o", "-", "--ctfd-token", "q7", report=report,
        )
        self.assertEqual(code, 0)
        data = json.loads(out)
        _v3_validator().validate(data)
        self.assertEqual(data["tool_results"][0]["stderr"], f"pin {REDACTED} used")

    def test_cli_secret_values_are_masked(self) -> None:
        report = _report()
        report.tool_results[0].stderr = "cli-only-t38-token-value and https://cli.example.invalid/hook/abc"
        code, out, _ = self._run(
            "--redact", "--format", "json", "-o", "-",
            "--ctfd-token", "cli-only-t38-token-value",
            "--webhook", "https://cli.example.invalid/hook/abc",
            report=report,
        )
        self.assertEqual(code, 0)
        self.assertNotIn("cli-only-t38-token-value", out)
        self.assertNotIn("cli.example.invalid/hook/abc", out)

    def test_default_reports_are_unchanged(self) -> None:
        code, out, report = self._run("--format", "json", "-o", "-")
        self.assertEqual(code, 0)
        self.assertEqual(out.rstrip("\n"), serialize_json_report(_report()))
        for secret in SECRETS:
            self.assertIn(secret, out)
        code, _, _ = self._run("-o", "plain")
        expected = self.work / "expected.txt"
        write_txt_report(_report(), expected)
        self.assertEqual(
            (self.work / "plain.txt").read_text(encoding="utf-8"),
            expected.read_text(encoding="utf-8"),
        )

    def test_redaction_does_not_change_results_for_other_outputs(self) -> None:
        report = _report()
        snapshot = copy.deepcopy(report)
        code, out, _ = self._run("--redact", "--quiet", "-o", "r", report=report)
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), FLAG)
        self.assertEqual(report, snapshot)

    def test_html_and_markdown_outputs_are_refused_with_redact(self) -> None:
        for argv in (("--format", "html"), ("--writeup", "w.md")):
            with self.subTest(argv=argv):
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as raised:
                    cli.parse_cli_args(["--lang", "en", "scan", "sample.bin", "--redact", *argv])
                self.assertEqual(raised.exception.code, 2)
                self.assertIn("--redact", stderr.getvalue())
                self.assertIn("HTML", stderr.getvalue())
                self.assertIn("Markdown", stderr.getvalue())
        self.assertFalse(any(self.work.iterdir()))

    def test_help_states_which_outputs_are_protected(self) -> None:
        for lang in ("en", "tr"):
            with self.subTest(lang=lang):
                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout), self.assertRaises(SystemExit):
                    cli.parse_cli_args(["--lang", lang, "scan", "--help"])
                text = " ".join(stdout.getvalue().split())
                self.assertIn("--redact", text)
                for word in ("TXT", "JSON", "HTML", "Markdown", "stderr", "--log-file"):
                    self.assertIn(word, text)


if __name__ == "__main__":
    unittest.main()
