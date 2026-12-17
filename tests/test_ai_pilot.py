import asyncio
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from jsonschema import Draft202012Validator

from dayi import ai_pilot
from dayi.ai_provider import ProviderError, _response_choice, select_provider
from dayi.cli import parse_cli_args
from dayi.reporter import ToolResult
from dayi.tools._plugin import PluginPhase, PluginRegistry, ToolPlugin


class ScriptedProvider:
    name = "scripted"
    model = None

    def __init__(self, *choices):
        self.decisions = iter(choices)
        self.calls = []

    async def choose(self, choices, context, timeout):
        self.calls.append((tuple(choices), context))
        return next(self.decisions)


class PilotTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.target = self.directory / "sample.txt"
        self.target.write_text("local sample", encoding="utf-8")
        self.invocations = []

        async def strings(context):
            self.invocations.append("strings")
            self.assertEqual(context.target.read_text(encoding="utf-8"), "local sample")
            self.assertNotEqual(context.target, self.target)
            return ToolResult("strings", ["strings", str(context.target)], 0, "encoded data", "", [], 0.01)

        async def text(context):
            self.invocations.append("text_stego_scanner")
            return ToolResult("text_stego", ["internal:text_stego", str(context.target)], 0, "", "", [], 0.01,
                              extracted_flags={"text_stego:base64": ["CTF{synthetic_test}"]})

        plugins = PluginRegistry((
            ToolPlugin("strings", PluginPhase.CONCURRENT, 30, strings),
            ToolPlugin("text_stego_scanner", PluginPhase.ARCHIVE, 12, text),
        ))
        registry = patch.object(ai_pilot, "_REGISTRY", plugins)
        registry.start()
        self.addCleanup(registry.stop)

    async def test_next_decision_receives_the_first_result_and_report_reuses_flag_sources(self):
        provider = ScriptedProvider("strings", "text_stego_scanner")
        trace = await ai_pilot.run_pilot(self.target, "Find the flag", "It is encoded", provider, 5)
        self.assertEqual(self.invocations, ["strings", "text_stego_scanner"])
        second_choices, second_context = provider.calls[1]
        self.assertEqual(second_choices, ("text_stego_scanner",))
        self.assertEqual(second_context["observations"][0]["stdout"], "encoded data")
        self.assertEqual(second_context["hint"], "It is encoded")
        self.assertEqual(trace["stop_reason"], "flag_candidate")
        flags = {"CTF{synthetic_test}": ["text_stego:base64"]}
        self.assertEqual(trace["steps"][1]["flag_attribution"], flags)
        self.assertEqual(trace["report"]["flag_attribution"], flags)

        output = self.directory / "trace.json"
        ai_pilot._publish(trace, str(output), self.target)
        saved = json.loads(output.read_text(encoding="utf-8"))
        schema = json.loads(
            (Path(ai_pilot.__file__).parent / "schemas/report-v3.json").read_text(encoding="utf-8")
        )
        validator = Draft202012Validator(schema)
        validator.validate(saved["report"])
        for step in saved["steps"]:
            artifact, = step["produced_files"]
            step_report = json.loads((self.directory / artifact).read_text(encoding="utf-8"))
            validator.validate(step_report)
            self.assertEqual(step_report["flag_attribution"], step["flag_attribution"])
        self.assertEqual(self.target.read_text(encoding="utf-8"), "local sample")

    async def test_repeated_and_unoffered_choices_do_not_execute(self):
        for selection in ("strings", "binwalk"):
            with self.subTest(selection=selection):
                self.invocations.clear()
                provider = ScriptedProvider("strings", selection)
                trace = await ai_pilot.run_pilot(self.target, "Find the flag", None, provider, 5)
                self.assertEqual(trace["stop_reason"], "invalid_selection")
                self.assertEqual(self.invocations, ["strings"])
                self.assertEqual(len(trace["steps"]), 1)

    async def test_model_decision_consumes_the_total_budget(self):
        class SlowProvider(ScriptedProvider):
            async def choose(self, choices, context, timeout):
                await asyncio.sleep(10)
                return "strings"

        trace = await ai_pilot.run_pilot(self.target, "Find the flag", None, SlowProvider(), 1)
        self.assertEqual(trace["stop_reason"], "timeout")
        self.assertEqual(trace["steps"], [])
        self.assertEqual(self.invocations, [])


class ProviderAndCLITests(unittest.TestCase):
    def test_test_provider_and_legacy_scan(self):
        with patch.dict(os.environ, {"OPENAI_API_KEY": ""}):
            self.assertEqual(select_provider("auto").name, "test")
            with self.assertRaises(ProviderError):
                select_provider("openai")
        self.assertEqual(parse_cli_args(["sample.txt"]).command, "scan")
        self.assertEqual(parse_cli_args(["ai", "sample.txt", "--question", "Find it"]).command, "ai")

    def test_response_choice_is_only_a_tool_id(self):
        def reply(content):
            return {"status": "completed", "output": [{"type": "message", "role": "assistant", "content": content}]}

        self.assertEqual(_response_choice(reply([{"type": "output_text", "text": '{"tool_id":"strings"}'}])),
                         "strings")
        with self.assertRaises(ProviderError):
            _response_choice(reply([{"type": "refusal", "refusal": "unavailable"}]))
        with self.assertRaises(ProviderError):
            _response_choice(reply([{"type": "output_text", "text": '{"tool_id":"strings","path":"/other"}'}]))


if __name__ == "__main__":
    unittest.main()
