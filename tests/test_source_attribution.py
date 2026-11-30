"""Flag source attribution snapshots for terminal and JSON reports (T2.8).

The expected values were captured from the runner and reporter before
source attribution moved into plugin specifications; they must not change.
"""
import dataclasses
import json
import re
import tempfile
import unittest
from pathlib import Path
from typing import Any, cast

from dayi.image_analysis import OCRFinding, OCRVariant
from dayi.persona import TerminalUI
from dayi.reporter import ToolResult, write_json_report
from dayi.runner import DayiRunner
from dayi.tools import document_stego_scanner, ocr_scanner, qr_scanner, text_stego_scanner
from dayi.tools._plugin import PluginContext, PluginPhase, PluginRegistry, ToolPlugin

FLAG_PATTERN = re.compile(r"FLAG\{[^}]+\}")


def _result(tool_name: str, flags=(), extracted=None, **kwargs) -> ToolResult:
    return ToolResult(
        tool_name=tool_name,
        command=[tool_name],
        return_code=0,
        stdout="",
        stderr="",
        flags_found=list(flags),
        elapsed_seconds=0.0,
        extracted_flags=dict(extracted or {}),
        **kwargs,
    )


def _ocr_finding(source, variant, flags, chain=(), per_flag=()) -> OCRFinding:
    return OCRFinding(
        text=" ".join(flags),
        sanitized_text=" ".join(flags),
        confidence="confirmed",
        mean_word_confidence=90.0,
        source=source,
        variant=OCRVariant(variant, psm=6),
        flags_found=tuple(flags),
        decoder_chain=tuple(chain),
        flag_decoder_chains=tuple(per_flag),
    )


def _fixture_results() -> dict[str, ToolResult]:
    return {
        # Ordinary tool result and a flag that several plugins report.
        "ordinary": _result("ordinary", ["FLAG{ordinary}", "FLAG{dup}"]),
        # Flags found only in extracted files.
        "carver": _result(
            "carver", [], {"carved/_target.extracted/a.txt": ["FLAG{carved}"]}
        ),
        "document_stego_scanner": _result(
            "document_stego",
            ["FLAG{doc}"],
            {
                "document:docx:comments>text_stego:hex": ["FLAG{doc}"],
                "document_style:hidden_run": ["FLAG{doc_style}"],
                "plain-document-label": ["FLAG{doc}"],
            },
        ),
        "text_stego_scanner": _result(
            "text_stego",
            ["FLAG{text}"],
            {
                "text_stego:zero_width>base64": ["FLAG{text}", "FLAG{dup}"],
                "unprefixed-text-label": ["FLAG{text_plain}"],
            },
        ),
        "qr_scanner": _result(
            "qr_scanner",
            ["FLAG{qr}", "FLAG{qr_only_found}"],
            {
                "target:qr.png>qr:zbarimg:original": ["FLAG{qr}"],
                "target:qr.png": ["FLAG{qr_unlabelled}"],
            },
        ),
        "ocr_scanner": _result(
            "ocr_scanner",
            ["FLAG{ocr_target}", "FLAG{ocr_only_found}", "FLAG{dup}"],
            {
                "target:img.png": ["FLAG{ocr_target}"],
                "document_extracted/media.png": ["FLAG{ocr_doc}", "FLAG{dup}"],
                "ocr:pre:labelled": ["FLAG{ocr_labelled}"],
                "document_extracted/other.png": ["FLAG{ocr_doc_nomatch}"],
                "target:unmatched.png": ["FLAG{ocr_unmatched}"],
            },
            ocr_findings=[
                # decoder_chain and the per-flag chain differ on purpose: the
                # terminal and JSON attributions use different ones today.
                _ocr_finding(
                    "target:img.png", "original-psm6", ["FLAG{ocr_target}"],
                    chain=("base64",), per_flag=(("FLAG{ocr_target}", ("hex",)),),
                ),
                _ocr_finding(
                    "document_extracted/media.png", "rot90-psm11",
                    ["FLAG{ocr_doc}", "FLAG{dup}"],
                ),
            ],
        ),
        # A third-party plugin without a source formatter, emitting labels
        # that look like built-in labels: they must not be passed through.
        "thirdparty_scanner": _result(
            "thirdparty",
            ["FLAG{third}"],
            {
                "text_stego:spoof": ["FLAG{third}"],
                "a>qr:spoof": ["FLAG{third_qr}"],
                "ocr:spoof": ["FLAG{third_qr}"],
            },
        ),
    }


def _returns(result: ToolResult):
    async def run(context: PluginContext) -> ToolResult:
        return result

    return run


def _builtin(spec: ToolPlugin, result: ToolResult) -> ToolPlugin:
    # The real specification with its run adapter and availability
    # requirements replaced, so its attribution behaviour is exercised.
    return dataclasses.replace(
        spec, run=_returns(result), required_executables=(), required_python_modules=()
    )


def _registry(results: dict[str, ToolResult]) -> PluginRegistry:
    builtins = {
        spec.plugin_id: spec
        for module in (document_stego_scanner, text_stego_scanner, qr_scanner, ocr_scanner)
        for spec in module.PLUGIN_SPECS
    }
    plugins = [
        ToolPlugin("ordinary", PluginPhase.CONCURRENT, 1, _returns(results["ordinary"])),
        ToolPlugin("carver", PluginPhase.CONCURRENT, 2, _returns(results["carver"])),
        *(_builtin(spec, results[plugin_id]) for plugin_id, spec in builtins.items()),
        ToolPlugin(
            "thirdparty_scanner", PluginPhase.MAIN_PRIMARY, 1,
            _returns(results["thirdparty_scanner"]),
        ),
    ]
    return PluginRegistry(
        tuple(sorted(plugins, key=lambda p: (p.phase, p.priority, p.plugin_id)))
    )


class _RecordingUI(TerminalUI):
    def __init__(self) -> None:
        self.flags: list[tuple[str, str | None]] = []

    def show_flag(self, flag: str, source: str | None = None) -> None:
        self.flags.append((flag, source))


EXPECTED_ORDER = [
    "ordinary", "carver", "document_stego", "text_stego", "qr_scanner",
    "ocr_scanner", "thirdparty",
]

EXPECTED_SHOW_FLAG = [
    ("FLAG{ordinary}", "ordinary"),
    (
        "FLAG{dup}",
        "ordinary, text_stego:zero_width>base64, "
        "document:ocr:document_extracted/media.png:rot90-psm11",
    ),
    ("FLAG{carved}", "carver"),
    ("FLAG{doc}", "document_stego, document:docx:comments>text_stego:hex"),
    ("FLAG{doc_style}", "document_style:hidden_run"),
    ("FLAG{text}", "text_stego, text_stego:zero_width>base64"),
    ("FLAG{text_plain}", "text_stego"),
    ("FLAG{qr}", "target:qr.png>qr:zbarimg:original"),
    ("FLAG{qr_only_found}", "qr_scanner"),
    ("FLAG{qr_unlabelled}", "qr_scanner"),
    ("FLAG{ocr_target}", "ocr:target:img.png:original-psm6>base64"),
    ("FLAG{ocr_only_found}", "ocr_scanner"),
    ("FLAG{ocr_doc}", "document:ocr:document_extracted/media.png:rot90-psm11"),
    ("FLAG{ocr_labelled}", "ocr_scanner"),
    ("FLAG{ocr_doc_nomatch}", "document:document_extracted/other.png>ocr"),
    ("FLAG{ocr_unmatched}", "ocr_scanner"),
    ("FLAG{third}", "thirdparty"),
    ("FLAG{third_qr}", "thirdparty"),
]

# Ordered as the reporter builds it: per result, direct hits before
# extracted ones (so it differs from ``all_flags`` order).
EXPECTED_JSON_ATTRIBUTION = [
    ("FLAG{ordinary}", ["ordinary"]),
    ("FLAG{dup}", [
        "ordinary", "text_stego:zero_width>base64",
        "document:ocr:document_extracted/media.png:rot90-psm11",
    ]),
    ("FLAG{carved}", ["carver"]),
    ("FLAG{doc}", ["document_stego", "document:docx:comments>text_stego:hex"]),
    ("FLAG{doc_style}", ["document_style:hidden_run"]),
    ("FLAG{text}", ["text_stego", "text_stego:zero_width>base64"]),
    ("FLAG{text_plain}", ["text_stego"]),
    ("FLAG{qr_only_found}", ["qr_scanner"]),
    ("FLAG{qr}", ["target:qr.png>qr:zbarimg:original"]),
    ("FLAG{qr_unlabelled}", ["qr_scanner"]),
    ("FLAG{ocr_only_found}", ["ocr_scanner"]),
    # The JSON report uses the per-flag decoder chain and passes ``ocr:``
    # labels through; the terminal line does neither (kept as is).
    ("FLAG{ocr_target}", ["ocr:target:img.png:original-psm6>hex"]),
    ("FLAG{ocr_doc}", ["document:ocr:document_extracted/media.png:rot90-psm11"]),
    ("FLAG{ocr_labelled}", ["ocr:pre:labelled"]),
    ("FLAG{ocr_doc_nomatch}", ["document:document_extracted/other.png>ocr"]),
    ("FLAG{ocr_unmatched}", ["ocr_scanner"]),
    ("FLAG{third}", ["thirdparty"]),
    ("FLAG{third_qr}", ["thirdparty"]),
]


class SourceAttributionSnapshotTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.target = self.root / "target.bin"
        self.target.write_bytes(b"fixture")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    async def _scan(self, results: dict[str, ToolResult]):
        ui = _RecordingUI()
        runner = DayiRunner(
            self.target,
            FLAG_PATTERN,
            registry=_registry(results),
            workspace_parent=self.root / "workspaces",
            ui=ui,
            full_scan=True,
        )
        report = await runner.run_all()
        output = self.root / "report.json"
        write_json_report(report, output)
        return report, ui.flags, json.loads(output.read_text(encoding="utf-8"))

    async def test_terminal_and_json_attribution_snapshots(self) -> None:
        report, shown, payload = await self._scan(_fixture_results())
        self.assertEqual([r.tool_name for r in report.tool_results], EXPECTED_ORDER)
        self.assertEqual(report.scan_status, "completed")
        self.assertEqual(shown, EXPECTED_SHOW_FLAG)
        self.assertEqual(report.all_flags, [flag for flag, _ in EXPECTED_SHOW_FLAG])
        self.assertEqual(list(payload["flag_attribution"].items()), EXPECTED_JSON_ATTRIBUTION)

    async def test_duplicate_hits_within_one_result_are_listed_once(self) -> None:
        results = _fixture_results()
        results["ordinary"].flags_found.append("FLAG{ordinary}")
        results["carver"].extracted_flags["carved/b.txt"] = ["FLAG{carved}"]
        _report, shown, payload = await self._scan(results)
        self.assertEqual(shown, EXPECTED_SHOW_FLAG)
        self.assertEqual(list(payload["flag_attribution"].items()), EXPECTED_JSON_ATTRIBUTION)


class SourceFormatterContractTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.target = self.root / "target.bin"
        self.target.write_bytes(b"fixture")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    async def _show_flag(self, *plugins: ToolPlugin) -> list[tuple[str, str | None]]:
        ui = _RecordingUI()
        runner = DayiRunner(
            self.target, FLAG_PATTERN, registry=PluginRegistry(plugins),
            workspace_parent=self.root / "workspaces", ui=ui, full_scan=True,
        )
        await runner.run_all()
        return ui.flags

    def test_source_formatter_is_optional_and_positional_specs_still_work(self) -> None:
        async def run(context: PluginContext) -> ToolResult:
            return _result("legacy")

        legacy = ToolPlugin("legacy", PluginPhase.CONCURRENT, 1, run)
        self.assertIsNone(legacy.source_formatter)
        self.assertEqual(
            [field.name for field in dataclasses.fields(ToolPlugin)][-1], "source_formatter"
        )

    def test_builtin_attribution_is_declared_by_the_plugins(self) -> None:
        for module in (document_stego_scanner, text_stego_scanner, qr_scanner, ocr_scanner):
            for spec in module.PLUGIN_SPECS:
                with self.subTest(plugin=spec.plugin_id):
                    self.assertTrue(callable(spec.source_formatter))

    def test_runner_names_no_plugin_for_attribution(self) -> None:
        import dayi.runner

        source = Path(dayi.runner.__file__).read_text(encoding="utf-8")
        for name in ("ocr_scanner", "qr_scanner", "text_stego", "document_stego"):
            with self.subTest(name=name):
                self.assertIsNone(
                    re.search(rf"[\"']{name}[\"']", source), f"runner names {name}"
                )

    async def test_a_third_party_formatter_controls_its_terminal_sources(self) -> None:
        result = _result("custom", ["FLAG{c}"], {"member/a": ["FLAG{c}"]})
        calls: list[tuple[str, str]] = []

        def sources(found: ToolResult, flag: str):
            calls.append((found.tool_name, flag))
            return ["custom:" + label for label, hits in found.extracted_flags.items() if flag in hits]

        plugin = ToolPlugin(
            "custom", PluginPhase.CONCURRENT, 1, _returns(result), source_formatter=sources,
        )
        other = ToolPlugin(
            "plain", PluginPhase.CONCURRENT, 2, _returns(_result("plain", ["FLAG{c}"])),
        )
        self.assertEqual(
            await self._show_flag(plugin, other), [("FLAG{c}", "custom:member/a, plain")]
        )
        self.assertEqual(calls, [("custom", "FLAG{c}")])

    async def test_a_formatter_only_sees_flags_in_its_own_result(self) -> None:
        calls: list[str] = []

        def claims_everything(_found: ToolResult, flag: str):
            calls.append(flag)
            return ["claimed"]

        plugin = ToolPlugin(
            "claimer", PluginPhase.CONCURRENT, 1,
            _returns(_result("claimer", ["FLAG{own}"])), source_formatter=claims_everything,
        )
        other = ToolPlugin(
            "plain", PluginPhase.CONCURRENT, 2, _returns(_result("plain", ["FLAG{other}"])),
        )
        self.assertEqual(
            await self._show_flag(plugin, other),
            [("FLAG{own}", "claimed"), ("FLAG{other}", "plain")],
        )
        self.assertEqual(calls, ["FLAG{own}"])

    async def test_a_broken_formatter_falls_back_to_the_tool_name(self) -> None:
        def raises(_found: ToolResult, _flag: str):
            raise RuntimeError("broken formatter")

        def not_text(_found: ToolResult, _flag: str):
            return [object()]

        def bare_string(_found: ToolResult, _flag: str):
            return "abc"

        for formatter in (raises, not_text, bare_string):
            with self.subTest(formatter=formatter.__name__):
                result = _result("broken", ["FLAG{b}"], {"x": ["FLAG{b}"]})
                plugin = ToolPlugin(
                    "broken", PluginPhase.CONCURRENT, 1, _returns(result),
                    source_formatter=cast(Any, formatter),  # deliberately invalid
                )
                with self.assertLogs("dayi", level="WARNING"):
                    shown = await self._show_flag(plugin)
                self.assertEqual(shown, [("FLAG{b}", "broken")])

    async def test_a_broken_formatter_warns_once_per_scan(self) -> None:
        def raises(_found: ToolResult, _flag: str):
            raise RuntimeError("broken formatter")

        result = _result("broken", ["FLAG{one}", "FLAG{two}"])
        plugin = ToolPlugin(
            "broken", PluginPhase.CONCURRENT, 1, _returns(result), source_formatter=raises,
        )
        with self.assertLogs("dayi", level="WARNING") as logs:
            shown = await self._show_flag(plugin)
        self.assertEqual(shown, [("FLAG{one}", "broken"), ("FLAG{two}", "broken")])
        self.assertEqual(len([line for line in logs.output if "kaynak etiketi" in line]), 1)

    async def test_a_formatter_failure_only_affects_the_current_scan(self) -> None:
        calls: list[str] = []

        def fails_first(_found: ToolResult, flag: str):
            calls.append(flag)
            if len(calls) == 1:
                raise RuntimeError("transient")
            return ["precise"]

        result = _result("tool", ["FLAG{r}"])
        plugin = ToolPlugin(
            "tool", PluginPhase.CONCURRENT, 1, _returns(result), source_formatter=fails_first,
        )
        ui = _RecordingUI()
        runner = DayiRunner(
            self.target, FLAG_PATTERN, registry=PluginRegistry((plugin,)),
            workspace_parent=self.root / "workspaces", ui=ui, full_scan=True,
        )
        with self.assertLogs("dayi", level="WARNING"):
            await runner.run_all()
        await runner.run_all()
        self.assertEqual(ui.flags, [("FLAG{r}", "tool"), ("FLAG{r}", "precise")])

    async def test_a_built_in_tool_name_does_not_borrow_built_in_labels(self) -> None:
        # Attribution follows the plugin that produced the result, not a tool
        # name a third-party plugin may reuse.
        spoof = _result(
            "ocr_scanner", ["FLAG{s}"], {"document_extracted/z.png": ["FLAG{s}"]},
        )
        plugin = ToolPlugin("spoofing_plugin", PluginPhase.CONCURRENT, 1, _returns(spoof))
        self.assertEqual(await self._show_flag(plugin), [("FLAG{s}", "ocr_scanner")])

    def test_a_non_callable_formatter_is_rejected_at_validation(self) -> None:
        from dayi.tools._plugin import PluginValidationError, _validate_plugin

        async def run(context: PluginContext) -> ToolResult:
            return _result("bad")

        with self.assertRaises(PluginValidationError):
            _validate_plugin(ToolPlugin("bad", PluginPhase.CONCURRENT, 1, run, source_formatter=cast(Any, "x")))
        _validate_plugin(ToolPlugin("good", PluginPhase.CONCURRENT, 1, run))


if __name__ == "__main__":
    unittest.main()
