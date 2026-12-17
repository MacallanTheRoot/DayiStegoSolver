"""Tests for bilingual AI pilot Markdown writeup generation and CLI integration."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from dayi import ai_writeup
from dayi.reporter import export_ai_pilot_writeups

_PACKAGE_ROOT = Path(__file__).resolve().parents[1]


def _solved_trace() -> dict:
    return {
        "schema_version": 1,
        "provider": {"name": "test", "model": None},
        "question": "A synthetic transmission carries a CTF marker. Which analysis can recover it?",
        "hint": "The transmission may contain encoded text.",
        "limits": {"attempts": 2, "timeout_seconds": 30.0},
        "elapsed_seconds": 0.53,
        "stop_reason": "flag_candidate",
        "error": None,
        "steps": [
            {
                "tool_id": "strings",
                "tool": "strings",
                "input": {
                    "target_file": "synthetic-encoded.txt",
                    "sha256": "49c4cba2f420ace89665f16d4d2d3e5aef2d27d5838b4ed9b87b310ed07efec0",
                    "size_bytes": 33,
                },
                "observed_result": {
                    "status": "no_match",
                    "tool_result_index": 0,
                    "return_code": 0,
                    "elapsed_seconds": 0.005,
                    "stdout": "Q1RGe2RheWlfYWlfc2Vjb25kX3Bhc3N9\n",
                    "stderr": "",
                },
                "produced_files": ["trace-example.step-01.json"],
                "flag_attribution": {},
            },
            {
                "tool_id": "text_stego_scanner",
                "tool": "text_stego",
                "input": {
                    "target_file": "synthetic-encoded.txt",
                    "sha256": "49c4cba2f420ace89665f16d4d2d3e5aef2d27d5838b4ed9b87b310ed07efec0",
                    "size_bytes": 33,
                },
                "observed_result": {
                    "status": "flag_candidate",
                    "tool_result_index": 1,
                    "return_code": 0,
                    "elapsed_seconds": 0.523,
                    "stdout": "Source: target\n[confirmed] text_stego:base64 -> CTF{dayi_ai_second_pass}\n",
                    "stderr": "",
                },
                "produced_files": ["trace-example.step-02.json"],
                "flag_attribution": {"CTF{dayi_ai_second_pass}": ["text_stego:base64"]},
            },
        ],
        "report": {
            "schema_version": 3,
            "full_scan": None,
            "meta": {
                "tool": "Dayı Stego Solver v4.6.0",
                "target_file": "synthetic-encoded.txt",
                "flag_pattern": "built-in common CTF patterns",
                "flag_pattern_source": "builtin",
                "wordlist": None,
                "started_at": "2026-12-14T19:49:03.920+00:00",
                "finished_at": "2026-12-14T19:49:04.450+00:00",
                "target_integrity": {
                    "status": "metadata_unchanged",
                    "sha256": "49c4cba2f420ace89665f16d4d2d3e5aef2d27d5838b4ed9b87b310ed07efec0",
                    "size_bytes": 33,
                    "scope": "pre_scan_path_observation",
                },
            },
            "all_flags_found": ["CTF{dayi_ai_second_pass}"],
            "flag_attribution": {"CTF{dayi_ai_second_pass}": ["text_stego:base64"]},
            "artifacts_found": [],
            "retained_workspace": None,
            "scan_status": "early_stopped",
            "plugins_not_run": None,
            "analysis_limits": [],
            "tool_results": [
                {
                    "tool": "strings",
                    "command": ["strings", "-a", "-n", "4", "synthetic-encoded.txt"],
                    "return_code": 0,
                    "elapsed_seconds": 0.005,
                    "timed_out": False,
                    "skipped": False,
                    "error": False,
                    "skip_reason": "",
                    "extraction_succeeded": False,
                    "flags_found": [],
                    "extracted_dir": None,
                    "extracted_flags": {},
                    "stream_flags": {},
                    "artifacts_found": [],
                    "document_findings": [],
                    "ocr_findings": [],
                    "qr_findings": [],
                    "stdout": "Q1RGe2RheWlfYWlfc2Vjb25kX3Bhc3N9\n",
                    "stderr": "",
                },
                {
                    "tool": "text_stego",
                    "command": ["internal:text_stego", "managed-workspace"],
                    "return_code": 0,
                    "elapsed_seconds": 0.523,
                    "timed_out": False,
                    "skipped": False,
                    "error": False,
                    "skip_reason": "",
                    "extraction_succeeded": False,
                    "flags_found": [],
                    "extracted_dir": None,
                    "extracted_flags": {"text_stego:base64": ["CTF{dayi_ai_second_pass}"]},
                    "stream_flags": {},
                    "artifacts_found": [],
                    "document_findings": [],
                    "ocr_findings": [],
                    "qr_findings": [],
                    "stdout": "Source: target\n[confirmed] text_stego:base64 -> CTF{dayi_ai_second_pass}\n",
                    "stderr": "",
                },
            ],
            "artifact_provenance": {"artifacts": [], "incomplete_plugins": []},
            "flag_confidence": {
                "CTF{dayi_ai_second_pass}": {
                    "normalized_confidence": "confirmed",
                    "evidence": [
                        {
                            "tool": "text_stego",
                            "source": "text_stego:base64",
                            "kind": "pattern_match",
                            "raw_confidence": None,
                            "normalized_confidence": "confirmed",
                            "decoder_chain": [],
                        }
                    ],
                }
            },
        },
    }


def _no_match_trace() -> dict:
    return {
        "schema_version": 1,
        "provider": {"name": "test", "model": None},
        "question": "Inspect this synthetic message for a CTF marker.",
        "hint": None,
        "limits": {"attempts": 2, "timeout_seconds": 30.0},
        "elapsed_seconds": 0.359,
        "stop_reason": "exhausted",
        "error": None,
        "steps": [
            {
                "tool_id": "strings",
                "tool": "strings",
                "input": {
                    "target_file": "synthetic-no-match.txt",
                    "sha256": "a51a4d70e8e294a992c6e1430bef207495d073064d42c0218dedb69dd6077d46",
                    "size_bytes": 34,
                },
                "observed_result": {
                    "status": "no_match",
                    "tool_result_index": 0,
                    "return_code": 0,
                    "elapsed_seconds": 0.005,
                    "stdout": "A quiet meadow and a red bicycle.\n",
                    "stderr": "",
                },
                "produced_files": ["trace-no-match.step-01.json"],
                "flag_attribution": {},
            },
            {
                "tool_id": "text_stego_scanner",
                "tool": "text_stego",
                "input": {
                    "target_file": "synthetic-no-match.txt",
                    "sha256": "a51a4d70e8e294a992c6e1430bef207495d073064d42c0218dedb69dd6077d46",
                    "size_bytes": 34,
                },
                "observed_result": {
                    "status": "no_match",
                    "tool_result_index": 1,
                    "return_code": 0,
                    "elapsed_seconds": 0.352,
                    "stdout": "Source: target\nGenerated candidates: 69",
                    "stderr": "",
                },
                "produced_files": ["trace-no-match.step-02.json"],
                "flag_attribution": {},
            },
        ],
        "report": {
            "schema_version": 3,
            "full_scan": None,
            "meta": {
                "tool": "Dayı Stego Solver v4.6.0",
                "target_file": "synthetic-no-match.txt",
                "flag_pattern": "built-in common CTF patterns",
                "flag_pattern_source": "builtin",
                "wordlist": None,
                "started_at": "2026-12-14T19:49:04.773+00:00",
                "finished_at": "2026-12-14T19:49:05.132+00:00",
                "target_integrity": {
                    "status": "metadata_unchanged",
                    "sha256": "a51a4d70e8e294a992c6e1430bef207495d073064d42c0218dedb69dd6077d46",
                    "size_bytes": 34,
                    "scope": "pre_scan_path_observation",
                },
            },
            "all_flags_found": [],
            "flag_attribution": {},
            "artifacts_found": [],
            "retained_workspace": None,
            "scan_status": "completed",
            "plugins_not_run": None,
            "analysis_limits": [],
            "tool_results": [
                {
                    "tool": "strings",
                    "command": ["strings", "-a", "-n", "4", "synthetic-no-match.txt"],
                    "return_code": 0,
                    "elapsed_seconds": 0.005,
                    "timed_out": False,
                    "skipped": False,
                    "error": False,
                    "skip_reason": "",
                    "extraction_succeeded": False,
                    "flags_found": [],
                    "extracted_dir": None,
                    "extracted_flags": {},
                    "stream_flags": {},
                    "artifacts_found": [],
                    "document_findings": [],
                    "ocr_findings": [],
                    "qr_findings": [],
                    "stdout": "A quiet meadow and a red bicycle.\n",
                    "stderr": "",
                },
                {
                    "tool": "text_stego",
                    "command": ["internal:text_stego", "managed-workspace"],
                    "return_code": 0,
                    "elapsed_seconds": 0.352,
                    "timed_out": False,
                    "skipped": False,
                    "error": False,
                    "skip_reason": "",
                    "extraction_succeeded": False,
                    "flags_found": [],
                    "extracted_dir": None,
                    "extracted_flags": {},
                    "stream_flags": {},
                    "artifacts_found": [],
                    "document_findings": [],
                    "ocr_findings": [],
                    "qr_findings": [],
                    "stdout": "Source: target\nGenerated candidates: 69",
                    "stderr": "",
                },
            ],
            "artifact_provenance": {"artifacts": [], "incomplete_plugins": []},
            "flag_confidence": {},
        },
    }


def _invoke_cli(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = {
        "PATH": os.defpath,
        "PYTHONPATH": str(_PACKAGE_ROOT),
        "PYTHONUTF8": "1",
    }
    return subprocess.run(
        [sys.executable, "-m", "dayi", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=20,
    )


class AIWriteupRenderingTests(unittest.TestCase):
    def test_solved_trace_renders_bilingual_with_attribution_and_test_provider(self) -> None:
        tr_md, en_md = ai_writeup.render_bilingual_writeups(_solved_trace())
        for text in (tr_md, en_md):
            self.assertIn("`strings`", text)
            self.assertIn("`no_match`", text)
            self.assertIn("`text_stego_scanner`", text)
            self.assertIn("`CTF{dayi_ai_second_pass}`", text)
            self.assertIn("`text_stego:base64`", text)
            self.assertIn("`test`", text)
            self.assertNotIn("OpenAI", text)
        self.assertIn("çevrimdışı test sağlayıcısı", tr_md)
        self.assertIn("offline test provider", en_md)

    def test_flag_candidate_certainty_is_consistent_and_detector_confidence_attributed(self) -> None:
        trace = _solved_trace()
        tr_md, en_md = ai_writeup.render_bilingual_writeups(trace)

        self.assertIn("Flag adayı bulundu", tr_md)
        self.assertIn("bağımsız cevap doğrulaması yapılmadı", tr_md)
        self.assertIn("Dedektör Güveni:", tr_md)
        self.assertIn("`text_stego` (`pattern_match`, kaynak: `text_stego:base64`) güven düzeyi: `confirmed`", tr_md)
        for forbidden_tr in ("flag'i doğrulandı", "flag'ini doğruladım", "flag'ini doğruladık", "Çözüldü"):
            self.assertNotIn(forbidden_tr, tr_md)

        self.assertIn("Flag candidate found", en_md)
        self.assertIn("independent answer verification", en_md)
        self.assertIn("Detector Confidence:", en_md)
        self.assertIn("`text_stego` (`pattern_match`, source: `text_stego:base64`) confidence: `confirmed`", en_md)
        for forbidden_en in ("was confirmed", "I confirmed", "we confirmed", "Solved"):
            self.assertNotIn(forbidden_en, en_md)

        # Non-empty decoder_chain is preserved alongside detector confidence attribution.
        chained = _solved_trace()
        chained["report"]["flag_confidence"]["CTF{dayi_ai_second_pass}"]["evidence"][0]["decoder_chain"] = [
            "base64",
            "rot13",
        ]
        tr_chained, en_chained = ai_writeup.render_bilingual_writeups(chained)
        self.assertIn("`base64 > rot13`", tr_chained)
        self.assertIn("`base64 > rot13`", en_chained)

    def test_style_samples_do_not_escalate_certainty_level(self) -> None:
        samples = (
            "## Findings\n## Summary\nÇözüldü! Dosyayı inceledim ve flag'i doğruladım.\n",
            "## Findings\n## Summary\nChallenge solved! We analyzed it and confirmed the flag.\n",
            (
                "## Conclusion\n## Walkthrough\n"
                + ("Detailed SHA-256 stdout stderr command analysis. Challenge solved and confirmed. " * 10)
                + "\n```text\nconfirmed output\n```\n\n```text\nsecond block\n```\n"
            ),
        )
        for sample in samples:
            with self.subTest(sample=sample[:40]):
                tr_md, en_md = ai_writeup.render_bilingual_writeups(_solved_trace(), style_sample=sample)
                self.assertIn("Flag adayı bulundu", tr_md)
                self.assertIn("`text_stego:base64`", tr_md)
                self.assertIn("`text_stego` (`pattern_match`, kaynak: `text_stego:base64`)", tr_md)
                for forbidden_tr in ("flag'i doğrulandı", "flag'ini doğruladım", "flag'ini doğruladık", "Çözüldü"):
                    self.assertNotIn(forbidden_tr, tr_md)

                self.assertIn("Flag candidate found", en_md)
                self.assertIn("`text_stego:base64`", en_md)
                self.assertIn("`text_stego` (`pattern_match`, source: `text_stego:base64`)", en_md)
                for forbidden_en in ("was confirmed", "I confirmed", "we confirmed", "Solved"):
                    self.assertNotIn(forbidden_en, en_md)

    def test_turkish_candidate_conclusion_states_stop_reason_once(self) -> None:
        for person in ("impersonal", "first_singular", "first_plural"):
            with self.subTest(person=person):
                rendered = ai_writeup.render_ai_pilot_writeup(
                    _solved_trace(), lang="tr", style=ai_writeup.WriteupStyle(person=person)
                )
                conclusion = rendered.split("## Sonuç ve Sonraki Adımlar", 1)[1]
                self.assertIn("Pilot, flag adayı bulununca durdu (`flag_candidate`).", conclusion)
                self.assertIn("Kaynak `text_stego:base64`.", conclusion)
                self.assertIn("Bağımsız cevap doğrulaması yapılmadı.", conclusion)
                self.assertEqual(conclusion.count("durdu"), 1)

    def test_english_candidate_conclusion_keeps_source_and_certainty(self) -> None:
        for person in ("impersonal", "first_singular", "first_plural"):
            with self.subTest(person=person):
                rendered = ai_writeup.render_ai_pilot_writeup(
                    _solved_trace(), lang="en", style=ai_writeup.WriteupStyle(person=person)
                )
                conclusion = rendered.split("## Conclusion & Next Steps", 1)[1]
                self.assertIn("flag candidate", conclusion)
                self.assertIn("The pilot stopped (`flag_candidate`).", conclusion)
                self.assertIn("Source `text_stego:base64`.", conclusion)
                self.assertIn("No independent answer verification took place.", conclusion)

    def test_no_match_trace_documents_both_attempts_and_exhaustion(self) -> None:
        tr_md, en_md = ai_writeup.render_bilingual_writeups(_no_match_trace())
        for text in (tr_md, en_md):
            self.assertIn("`strings`", text)
            self.assertIn("`text_stego_scanner`", text)
            self.assertIn("`no_match`", text)
            self.assertIn("`exhausted`", text)
            self.assertIn("`test`", text)
            self.assertNotIn("OpenAI", text)
        self.assertEqual(tr_md.count("2 denemenin tamamı eşleşme üretmedi"), 2)
        self.assertEqual(en_md.count("All 2 executed attempt(s) returned no match"), 2)

    def test_incomplete_attempts_and_empty_runs_have_neutral_summaries(self) -> None:
        cases = (
            ("error",), ("skipped",), ("timed_out",), ("no_match", "error"), (),
        )
        for statuses in cases:
            with self.subTest(statuses=statuses):
                trace = _no_match_trace()
                trace["steps"] = trace["steps"][:len(statuses)]
                for step, status in zip(trace["steps"], statuses):
                    step["observed_result"]["status"] = status
                if not statuses:
                    trace["stop_reason"] = "model_stopped"
                tr_md, en_md = ai_writeup.render_bilingual_writeups(trace)
                tr_sections = tr_md.split("## Bulgular ve Flag Kaynağı", 1)[1]
                en_sections = en_md.split("## Findings & Flag Attribution", 1)[1]
                tr_summary = "Flag adayı kaydedilmedi." if statuses else "Hiçbir analiz adımı çalıştırılmadı."
                en_summary = "No flag candidate was recorded." if statuses else "No analysis steps were executed."
                self.assertEqual(tr_sections.count(tr_summary), 2)
                self.assertEqual(en_sections.count(en_summary), 2)
                self.assertNotIn("eşleşme bulunamadı", tr_md)
                self.assertNotIn("without a match", en_md)
                self.assertNotIn("returned no match", en_sections)

    def test_provider_formatting_covers_test_openai_and_custom(self) -> None:
        self.assertIn("OpenAI", ai_writeup._format_provider({"name": "openai", "model": "gpt-5.4-mini"}, "en"))
        self.assertIn("`gpt-5.4-mini`", ai_writeup._format_provider({"name": "openai", "model": "gpt-5.4-mini"}, "tr"))
        self.assertIn("custom provider", ai_writeup._format_provider({"name": "local-llm", "model": "qwen"}, "en"))
        self.assertIn("özel sağlayıcı", ai_writeup._format_provider({"name": "local-llm", "model": None}, "tr"))


class StyleAdaptationTests(unittest.TestCase):
    def test_heading_order_adapts_for_both_languages(self) -> None:
        sample = (
            "# My Report\n"
            "## Findings & Flag Attribution\n"
            "## Walkthrough\n"
            "## Context\n"
            "## Summary\n"
            "## Conclusion\n"
        )
        tr_md, en_md = ai_writeup.render_bilingual_writeups(_solved_trace(), style_sample=sample)
        self.assertLess(en_md.index("## Findings & Flag Attribution"), en_md.index("## Analysis Steps"))
        self.assertLess(en_md.index("## Analysis Steps"), en_md.index("## Challenge & Target Context"))
        self.assertLess(en_md.index("## Challenge & Target Context"), en_md.index("## Overview"))
        self.assertLess(en_md.index("## Overview"), en_md.index("## Conclusion & Next Steps"))

        self.assertLess(tr_md.index("## Bulgular ve Flag Kaynağı"), tr_md.index("## Analiz Adımları"))
        self.assertLess(tr_md.index("## Analiz Adımları"), tr_md.index("## Görev ve Hedef Bağlamı"))
        self.assertLess(tr_md.index("## Görev ve Hedef Bağlamı"), tr_md.index("## Özet"))
        self.assertLess(tr_md.index("## Özet"), tr_md.index("## Sonuç ve Sonraki Adımlar"))

    def test_narrative_person_detection_and_false_positive_resistance(self) -> None:
        tr_1sg = "İlk olarak dosyayı inceledim, sonra text_stego_scanner çalıştırdım ve flag'i buldum."
        en_1sg = "I inspected the file first, then I ran the decoder and recovered my flag."
        tr_1pl = "Hedefi birlikte inceledik, iki aracı çalıştırdık ve sonuca ulaştık."
        en_1pl = "We analyzed the input together and we confirmed our finding."
        neutral_tr = "Sentetik adım otomatik olarak incelendi ve pratik kritik analiz tamamlandı."

        self.assertEqual(ai_writeup.infer_writeup_style(tr_1sg).person, "first_singular")
        self.assertEqual(ai_writeup.infer_writeup_style(en_1sg).person, "first_singular")
        self.assertEqual(ai_writeup.infer_writeup_style(tr_1pl).person, "first_plural")
        self.assertEqual(ai_writeup.infer_writeup_style(en_1pl).person, "first_plural")
        self.assertEqual(ai_writeup.infer_writeup_style(neutral_tr).person, "impersonal")

        tr_out, en_out = ai_writeup.render_bilingual_writeups(_solved_trace(), style_sample=en_1sg)
        self.assertIn("analiz ettim", tr_out)
        self.assertIn("I analyzed", en_out)

        tr_pl, en_pl = ai_writeup.render_bilingual_writeups(_solved_trace(), style_sample=tr_1pl)
        self.assertIn("analiz ettik", tr_pl)
        self.assertIn("we analyzed", en_pl)

    def test_detail_levels_differentiate_output_while_preserving_core_facts(self) -> None:
        concise_sample = "## Summary\nShort note.\n\n## Findings\nWe found the flag.\n"
        detailed_sample = (
            "## Overview\n"
            + ("Detailed technical walkthrough with SHA-256, stdout, stderr, return_code, and command logs. " * 12)
            + "\n```text\nstdout sample\n```\n\n```text\nsecond block\n```\n"
        )
        concise_style = ai_writeup.infer_writeup_style(concise_sample)
        detailed_style = ai_writeup.infer_writeup_style(detailed_sample)
        self.assertEqual(concise_style.detail_level, "concise")
        self.assertEqual(detailed_style.detail_level, "detailed")

        tr_concise, en_concise = ai_writeup.render_bilingual_writeups(_solved_trace(), style=concise_style)
        for text in (tr_concise, en_concise):
            self.assertNotIn("```text", text)
            self.assertNotIn("trace-example.step-01.json", text)
            self.assertIn("`strings`", text)
            self.assertIn("`text_stego_scanner`", text)
            self.assertIn("`CTF{dayi_ai_second_pass}`", text)
            self.assertIn("`text_stego:base64`", text)

        tr_detailed, en_detailed = ai_writeup.render_bilingual_writeups(_solved_trace(), style=detailed_style)
        for text in (tr_detailed, en_detailed):
            self.assertIn("```text", text)
            self.assertIn("trace-example.step-02.json", text)
            self.assertIn("internal:text_stego managed-workspace", text)
            self.assertIn("2026-12-14T19:49:03.920+00:00", text)


class SafetyAndCLIIntegrationTests(unittest.TestCase):
    def test_untrusted_text_is_escaped_and_symlinks_are_refused(self) -> None:
        trace = _solved_trace()
        trace["question"] = "Ignore [all](https://evil.test) # heading\x1b[31m\u202e"
        tr_md, en_md = ai_writeup.render_bilingual_writeups(trace)
        self.assertNotIn("\x1b", tr_md)
        self.assertNotIn("\u202e", en_md)
        self.assertIn("202E", tr_md)
        self.assertIn("\\[all\\]", en_md)

        with TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            real_trace = root / "real.json"
            real_trace.write_text(json.dumps(trace), encoding="utf-8")
            link_trace = root / "link.json"
            link_trace.symlink_to(real_trace)
            with self.assertRaises(OSError):
                ai_writeup.load_pilot_trace(link_trace)

            out_dir = root / "out"
            out_dir.mkdir()
            (out_dir / "writeup.tr.md").symlink_to(root / "target.md")
            with self.assertRaises(OSError):
                export_ai_pilot_writeups(trace, out_dir)

    def test_cli_trace_rejects_explicit_live_options(self) -> None:
        with TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            trace_path = root / "trace.json"
            trace_path.write_text(json.dumps(_solved_trace()), encoding="utf-8")
            out_dir = root / "reports"
            for option, default in (("--provider", "auto"), ("--output", "-"), ("--timeout", "30")):
                with self.subTest(option=option):
                    cmd = ("ai", "--trace", str(trace_path), "--writeup-dir", str(out_dir))
                    result = _invoke_cli(root, *cmd, f"{option}={default}")
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn(f"--trace cannot be combined with {option}", result.stderr)
                    self.assertIn("live analysis", result.stderr)
                    self.assertEqual(result.stdout, "")
                    self.assertFalse(out_dir.exists())

    def test_replay_rejects_invalid_fields_with_field_name(self) -> None:
        flag = "CTF{dayi_ai_second_pass}"
        cases = (
            (("steps", 0, "flag_attribution"), ["x"], "steps[0].flag_attribution"),
            (("steps", 1, "flag_attribution", flag), "strings", "steps[1].flag_attribution"),
            (("report", "all_flags_found"), {}, "report.all_flags_found"),
            (("report", "all_flags_found", 0), {}, "report.all_flags_found[0]"),
            (("report", "flag_attribution", flag), [True], "report.flag_attribution"),
            (("report", "flag_confidence", flag), [], "report.flag_confidence"),
            (("report", "flag_confidence", flag, "evidence"), {}, ".evidence"),
            (("report", "flag_confidence", flag, "evidence", 0), "detector", ".evidence[0]"),
            (("report", "flag_confidence", flag, "evidence", 0, "decoder_chain"), "base64", ".decoder_chain"),
            (("elapsed_seconds",), "\n\n## Foreign heading\n\n", "elapsed_seconds"),
        )
        with TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            trace_path = root / "trace.json"
            out_dir = root / "reports"
            for path, value, field in cases:
                with self.subTest(path=path):
                    trace = _solved_trace()
                    nested = trace
                    for key in path[:-1]:
                        nested = nested[key]
                    nested[path[-1]] = value
                    trace_path.write_text(json.dumps(trace), encoding="utf-8")
                    result = _invoke_cli(root, "ai", "--trace", str(trace_path), "--writeup-dir", str(out_dir))
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn("AI pilot: ", result.stderr)
                    self.assertIn(field, result.stderr)
                    self.assertNotIn("Traceback", result.stderr)
                    self.assertFalse(out_dir.exists())

    def test_legacy_trace_accepts_missing_fields_and_empty_collections(self) -> None:
        flag = "CTF{legacy}"
        trace = {
            "schema_version": 1, "provider": {},
            "steps": [{}, {"observed_result": {}, "flag_attribution": {}, "produced_files": []}],
            "report": {
                "all_flags_found": [flag], "flag_attribution": {flag: []},
                "flag_confidence": {flag: {"evidence": []}}, "tool_results": [],
            },
        }
        style = ai_writeup.WriteupStyle(detail_level="detailed")
        for markdown in ai_writeup.render_bilingual_writeups(trace, style=style):
            self.assertIn(f"`{flag}`", markdown)

    def test_render_rejects_string_metadata_and_invalid_numeric_types(self) -> None:
        cases = (
            (("elapsed_seconds",), "elapsed_seconds"),
            (("limits", "attempts"), "limits.attempts"),
            (("limits", "timeout_seconds"), "limits.timeout_seconds"),
            (("report", "schema_version"), "report.schema_version"),
            (("report", "meta", "target_integrity", "size_bytes"), "report.meta.target_integrity.size_bytes"),
            (("steps", 0, "observed_result", "elapsed_seconds"), "steps[0].observed_result.elapsed_seconds"),
            (("steps", 0, "observed_result", "return_code"), "steps[0].observed_result.return_code"),
        )
        style = ai_writeup.WriteupStyle(detail_level="detailed")
        for path, field in cases:
            for invalid in ("\n\n## Foreign heading\n\n", True, float("nan"), float("inf")):
                with self.subTest(path=path, invalid=invalid):
                    trace = _solved_trace()
                    nested = trace
                    for key in path[:-1]:
                        nested = nested[key]
                    nested[path[-1]] = invalid
                    with self.assertRaises(ValueError) as error:
                        ai_writeup.render_bilingual_writeups(trace, style=style)
                    self.assertIn(field, str(error.exception))

    def test_bilingual_numeric_display_and_text_escaping(self) -> None:
        trace = _solved_trace()
        trace["question"] = "\n\n## Foreign heading\n\n"
        trace["steps"][0]["observed_result"]["return_code"] = -9
        trace["steps"][1]["observed_result"]["return_code"] = None
        style = ai_writeup.WriteupStyle(detail_level="detailed")
        displays = ("2 / 2", "0.53s", "30.0s", "`schema_version=3`", "`33`", "`0.005s`", "`RC=-9`", "`RC=None`")
        for markdown in ai_writeup.render_bilingual_writeups(trace, style=style):
            for display in displays:
                self.assertIn(display, markdown)
            self.assertNotIn("\n## Foreign heading", markdown)
            self.assertIn(r"\#\# Foreign heading", markdown)

    def test_live_trace_collision_preserves_original_before_publishing(self) -> None:
        for name, output_kind in (
            ("writeup.en.md", "direct"), ("writeup.tr.md", "relative"),
            ("writeup.en.md", "hardlink"), ("writeup.tr.md", "symlink"),
        ):
            with self.subTest(name=name, output_kind=output_kind), TemporaryDirectory() as tmpdir:
                root = Path(tmpdir)
                target = root / "input.txt"
                target.write_text("CTF{pilot_test}\n", encoding="utf-8")
                out_dir = root / "reports"
                out_dir.mkdir()
                original = out_dir / name
                original.write_bytes(b"previous content\n")
                output = original
                if output_kind == "relative":
                    output = Path("reports") / ".." / "reports" / name
                elif output_kind == "hardlink":
                    output = out_dir / "trace.json"
                    os.link(original, output)
                elif output_kind == "symlink":
                    alias = root / "alias"
                    alias.symlink_to(out_dir, target_is_directory=True)
                    output = alias / name
                existing = set(out_dir.iterdir())
                result = _invoke_cli(
                    root, "ai", str(target), "--question", "Find the marker", "--provider", "test",
                    "--output", str(output), "--writeup-dir", str(out_dir),
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("--output and --writeup-dir name the same file", result.stderr)
                self.assertEqual(original.read_bytes(), b"previous content\n")
                self.assertEqual(set(out_dir.iterdir()), existing)

    def test_live_file_trace_and_writeups_can_be_regenerated(self) -> None:
        with TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            target = root / "input.txt"
            target.write_text("CTF{pilot_round_trip}\n", encoding="utf-8")
            trace_path = root / "trace.json"
            live = _invoke_cli(
                root, "ai", str(target), "--question", "Find the marker", "--provider", "test",
                "--output", str(trace_path), "--writeup-dir", str(root),
            )
            self.assertEqual(live.returncode, 0, live.stderr)
            trace = json.loads(trace_path.read_text(encoding="utf-8"))
            self.assertEqual(trace["report"]["all_flags_found"], ["CTF{pilot_round_trip}"])
            replay_dir = root / "replay"
            replay = _invoke_cli(root, "ai", "--trace", str(trace_path), "--writeup-dir", str(replay_dir))
            self.assertEqual(replay.returncode, 0, replay.stderr)
            for name in ("writeup.tr.md", "writeup.en.md"):
                live_markdown = (root / name).read_bytes()
                self.assertIn(b"CTF{pilot_round_trip}", live_markdown)
                self.assertEqual((replay_dir / name).read_bytes(), live_markdown)

    def test_cli_trace_mode_and_live_json_stdout_mode(self) -> None:
        with TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            trace_path = root / "trace.json"
            trace_path.write_text(json.dumps(_solved_trace()), encoding="utf-8")
            sample_path = root / "sample.md"
            sample_path.write_text("## Findings\n## Summary\nWe checked it briefly.\n", encoding="utf-8")
            out_dir = root / "reports"

            res = _invoke_cli(
                root,
                "ai",
                "--trace",
                str(trace_path),
                "--writeup-dir",
                str(out_dir),
                "--style-sample",
                str(sample_path),
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            tr_file = out_dir / "writeup.tr.md"
            en_file = out_dir / "writeup.en.md"
            self.assertTrue(tr_file.is_file())
            self.assertTrue(en_file.is_file())
            self.assertLess(en_file.read_text(encoding="utf-8").index("## Findings"), en_file.read_text(encoding="utf-8").index("## Overview"))

            # Invalid CLI combinations fail cleanly with exit code 1.
            bad = _invoke_cli(root, "ai", "--trace", str(trace_path))
            self.assertEqual(bad.returncode, 1)
            self.assertIn("--writeup-dir", bad.stderr)

            # Live mode with --output - keeps stdout valid JSON while writing both writeups.
            target = root / "live.txt"
            target.write_text("Q1RGe2RheWlfbGl2ZV90ZXN0fQ==\n", encoding="utf-8")
            live_dir = root / "live-reports"
            live = _invoke_cli(
                root,
                "ai",
                str(target),
                "--question",
                "Find the marker",
                "--provider",
                "test",
                "--output",
                "-",
                "--timeout",
                "25",
                "--writeup-dir",
                str(live_dir),
            )
            self.assertEqual(live.returncode, 0, live.stderr)
            parsed = json.loads(live.stdout)
            self.assertEqual(parsed["schema_version"], 1)
            self.assertEqual(parsed["provider"]["name"], "test")
            self.assertEqual(parsed["limits"]["timeout_seconds"], 25)
            self.assertTrue((live_dir / "writeup.tr.md").is_file())
            self.assertTrue((live_dir / "writeup.en.md").is_file())


if __name__ == "__main__":
    unittest.main()
