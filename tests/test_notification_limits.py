"""Per-scan notification budgets and bounded dispatch (T3.11, TM-C01).

Every test uses a fake transport in place of the network request; no real
CTFd or Discord endpoint or credential is involved.
"""

import asyncio
import os
import re
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from typing import Any, cast
from unittest.mock import patch

from dayi.integrations import (
    CTFD_MAX_ATTEMPTS_PER_SCAN,
    DISCORD_MAX_ATTEMPTS_PER_SCAN,
    MAX_CONCURRENT_REQUESTS_PER_CHANNEL,
    IntegrationManager,
    _HttpResponse,
    build_integration,
)
from dayi.reporter import ToolResult
from dayi.runner import DayiRunner
from dayi.tools._plugin import PluginPhase, PluginRegistry, ToolPlugin

_CTFD_URL = "https://ctfd.invalid/ctfd-secret-path"
_CTFD_TOKEN = "ctfd-secret-token"
_WEBHOOK_URL = "https://discord.invalid/api/webhooks/1/webhook-secret"
_SECRETS = ("ctfd-secret", "webhook-secret", "ctfd.invalid", "discord.invalid")
_DECOY_COUNT = 300


class _FakeEndpoint:
    """Stand-in for one isolated urllib request; records what it was asked."""

    def __init__(
        self,
        *,
        outcome: str = "ok",
        gated: bool = False,
        gated_channels: tuple[str, ...] = ("ctfd", "discord"),
    ) -> None:
        self.outcome = outcome
        self.gate = asyncio.Event()
        self.gated_channels = gated_channels
        if not gated:
            self.gate.set()
        self.calls: dict[str, list[dict]] = {"ctfd": [], "discord": []}
        self.in_flight: Counter[str] = Counter()
        self.max_in_flight: Counter[str] = Counter()

    def count(self, channel: str) -> int:
        return len(self.calls[channel])

    async def __call__(self, url, payload, headers, read_body, *, timeout, worker=None):
        del headers, read_body, timeout, worker
        channel = "ctfd" if url.endswith("/api/v1/challenges/attempt") else "discord"
        self.calls[channel].append(payload)
        self.in_flight[channel] += 1
        self.max_in_flight[channel] = max(
            self.max_in_flight[channel], self.in_flight[channel]
        )
        try:
            if channel in self.gated_channels:
                await self.gate.wait()
            await asyncio.sleep(0)
            if self.outcome == "network":
                raise OSError("connection refused webhook-secret")
            if self.outcome == "timeout":
                raise asyncio.TimeoutError()
            if self.outcome == "rejected":
                return _HttpResponse(500, None, False)
            if channel == "ctfd":
                return _HttpResponse(200, b'{"data": {"status": "correct"}}', False)
            return _HttpResponse(204, None, False)
        finally:
            self.in_flight[channel] -= 1


def _both_channels() -> IntegrationManager:
    with patch("dayi.integrations._resolve_aiohttp", return_value=None):
        return IntegrationManager(
            webhook_url=_WEBHOOK_URL,
            ctfd_url=_CTFD_URL,
            ctfd_token=_CTFD_TOKEN,
            challenge_id=7,
        )


def _decoys(count: int = _DECOY_COUNT, prefix: str = "decoy") -> list[str]:
    return [f"CTF{{{prefix}_{index:04d}}}" for index in range(count)]


async def _settle(rounds: int = 20) -> None:
    for _ in range(rounds):
        await asyncio.sleep(0)


class BudgetTests(unittest.IsolatedAsyncioTestCase):
    def test_owner_approved_limits(self) -> None:
        self.assertEqual(CTFD_MAX_ATTEMPTS_PER_SCAN, 5)
        self.assertEqual(DISCORD_MAX_ATTEMPTS_PER_SCAN, 10)
        self.assertEqual(MAX_CONCURRENT_REQUESTS_PER_CHANNEL, 2)

    async def test_300_decoys_stop_at_exact_attempt_caps(self) -> None:
        endpoint = _FakeEndpoint()
        manager = _both_channels()
        with patch("dayi.integrations._run_urllib_post_isolated", endpoint):
            for flag in _decoys():
                manager.notify(flag, "tool")
            await manager.drain()

        self.assertEqual(endpoint.count("ctfd"), CTFD_MAX_ATTEMPTS_PER_SCAN)
        self.assertEqual(endpoint.count("discord"), DISCORD_MAX_ATTEMPTS_PER_SCAN)
        # The first flags found are the ones delivered, in discovery order.
        self.assertEqual(
            [call["submission"] for call in endpoint.calls["ctfd"]],
            _decoys()[:CTFD_MAX_ATTEMPTS_PER_SCAN],
        )
        self.assertEqual(
            manager.suppressed_deliveries,
            {"ctfd": _DECOY_COUNT - 5, "discord": _DECOY_COUNT - 10},
        )
        self.assertEqual(len(manager.delivery_results), 15)
        self.assertTrue(all(result.success for result in manager.delivery_results))

    async def test_each_channel_has_an_independent_budget(self) -> None:
        def discord_only() -> IntegrationManager:
            return IntegrationManager(webhook_url=_WEBHOOK_URL)

        def ctfd_only() -> IntegrationManager:
            return IntegrationManager(
                ctfd_url=_CTFD_URL, ctfd_token=_CTFD_TOKEN, challenge_id=7
            )

        for build, channel, cap in (
            (discord_only, "discord", 10),
            (ctfd_only, "ctfd", 5),
        ):
            with self.subTest(channel=channel):
                endpoint = _FakeEndpoint()
                with patch("dayi.integrations._resolve_aiohttp", return_value=None):
                    manager = build()
                with patch("dayi.integrations._run_urllib_post_isolated", endpoint):
                    for flag in _decoys(40):
                        manager.notify(flag, "tool")
                    await manager.drain()
                self.assertEqual(endpoint.count(channel), cap)
                self.assertEqual(sum(endpoint.max_in_flight.values()), 2)

    async def test_duplicates_neither_dispatch_twice_nor_spend_budget(self) -> None:
        endpoint = _FakeEndpoint()
        manager = _both_channels()
        with patch("dayi.integrations._run_urllib_post_isolated", endpoint):
            for _ in range(50):
                manager.notify("CTF{same}", "first")
            for flag in _decoys(4):
                manager.notify(flag, "tool")
                manager.notify(flag, "other-tool")
            await manager.drain()

        self.assertEqual(endpoint.count("ctfd"), 5)
        self.assertEqual(endpoint.count("discord"), 5)
        self.assertEqual(manager.suppressed_deliveries, {"ctfd": 0, "discord": 0})

    async def test_failed_attempts_are_not_retried_and_spend_the_budget(self) -> None:
        for outcome, category in (
            ("network", "network"),
            ("timeout", "timeout"),
            ("rejected", "rejected"),
        ):
            with self.subTest(outcome=outcome):
                endpoint = _FakeEndpoint(outcome=outcome)
                manager = _both_channels()
                with patch("dayi.integrations._run_urllib_post_isolated", endpoint):
                    for flag in _decoys(30):
                        manager.notify(flag, "tool")
                    await manager.drain()
                    # A failed flag found again is not sent again.
                    manager.notify(_decoys(1)[0], "tool")
                    await manager.drain()

                self.assertEqual(endpoint.count("ctfd"), 5)
                self.assertEqual(endpoint.count("discord"), 10)
                self.assertEqual(len(manager.delivery_results), 15)
                self.assertTrue(
                    all(
                        result.attempted
                        and not result.success
                        and result.error_category == category
                        for result in manager.delivery_results
                    )
                )

    async def test_single_flag_scan_is_unchanged(self) -> None:
        endpoint = _FakeEndpoint()
        manager = _both_channels()
        with patch(
            "dayi.integrations._run_urllib_post_isolated", endpoint
        ), self.assertLogs("dayi", level="DEBUG") as captured:
            manager.notify("CTF{only}", "strings")
            await manager.drain()

        self.assertEqual(endpoint.calls["ctfd"], [{"challenge_id": 7, "submission": "CTF{only}"}])
        self.assertEqual(endpoint.count("discord"), 1)
        self.assertEqual(manager.suppressed_deliveries, {"ctfd": 0, "discord": 0})
        self.assertTrue(all(result.success for result in manager.delivery_results))
        rendered = "\n".join(captured.output)
        self.assertIn("Müjde", rendered)
        self.assertNotIn("sınır", rendered)


class BoundedWorkTests(unittest.IsolatedAsyncioTestCase):
    async def test_concurrency_is_exactly_two_per_channel(self) -> None:
        endpoint = _FakeEndpoint(gated=True)
        manager = _both_channels()
        with patch("dayi.integrations._run_urllib_post_isolated", endpoint):
            for flag in _decoys():
                manager.notify(flag, "tool")
            await _settle()
            self.assertEqual(endpoint.in_flight["ctfd"], 2)
            self.assertEqual(endpoint.in_flight["discord"], 2)
            endpoint.gate.set()
            await manager.drain()

        self.assertEqual(endpoint.max_in_flight["ctfd"], 2)
        self.assertEqual(endpoint.max_in_flight["discord"], 2)

    async def test_pending_work_and_tasks_are_bounded(self) -> None:
        endpoint = _FakeEndpoint(gated=True)
        manager = _both_channels()
        created: list[object] = []
        real_create_task = asyncio.create_task

        def counting_create_task(coro, *args, **kwargs):
            task = real_create_task(coro, *args, **kwargs)
            created.append(task)
            return task

        with patch("dayi.integrations._run_urllib_post_isolated", endpoint), patch(
            "dayi.integrations.asyncio.create_task", counting_create_task
        ):
            for flag in _decoys():
                manager.notify(flag, "tool")
            # Only budgeted flags are kept; the rest are counted, not queued.
            self.assertLessEqual(len(manager._pending), DISCORD_MAX_ATTEMPTS_PER_SCAN)
            self.assertLessEqual(len(manager._tasks), MAX_CONCURRENT_REQUESTS_PER_CHANNEL)
            endpoint.gate.set()
            await manager.drain()

        self.assertLessEqual(len(created), MAX_CONCURRENT_REQUESTS_PER_CHANNEL)
        self.assertFalse(manager._pending)
        self.assertFalse(manager._tasks)


class CancellationTests(unittest.IsolatedAsyncioTestCase):
    async def test_cancel_during_dispatch_starts_no_new_requests(self) -> None:
        endpoint = _FakeEndpoint(gated=True)
        manager = _both_channels()
        with patch("dayi.integrations._run_urllib_post_isolated", endpoint):
            # Three flags: two in flight per channel, one queued, and budget
            # left over so only the cancellation can stop later sends.
            for flag in _decoys(3):
                manager.notify(flag, "tool")
            await _settle()
            self.assertEqual(endpoint.count("ctfd"), 2)
            self.assertEqual(endpoint.count("discord"), 2)
            self.assertEqual(len(manager._pending), 1)

            manager.cancel_pending()
            self.assertFalse(manager._pending)
            endpoint.gate.set()
            await manager.drain()
            manager.notify("CTF{late}", "tool")
            await _settle()
            await manager.drain()

        # The two requests per channel already in flight may finish; nothing
        # queued or found later is sent.
        self.assertEqual(endpoint.count("ctfd"), 2)
        self.assertEqual(endpoint.count("discord"), 2)
        self.assertFalse(manager._tasks)

    async def test_cancel_with_only_queued_work_sends_nothing(self) -> None:
        endpoint = _FakeEndpoint()
        manager = _both_channels()
        with patch("dayi.integrations._run_urllib_post_isolated", endpoint):
            for flag in _decoys(20):
                manager.notify(flag, "tool")
            # Cancel before the event loop lets any worker run.
            manager.cancel_pending()
            await manager.drain()

        self.assertEqual(endpoint.count("ctfd"), 0)
        self.assertEqual(endpoint.count("discord"), 0)
        self.assertFalse(manager._tasks)

    async def test_drain_timeout_cancels_in_flight_and_queued_work(self) -> None:
        endpoint = _FakeEndpoint(gated=True)
        manager = _both_channels()
        with patch("dayi.integrations._run_urllib_post_isolated", endpoint):
            for flag in _decoys(3):
                manager.notify(flag, "tool")
            await manager.drain(timeout=0.05)
            endpoint.gate.set()
            manager.notify("CTF{after-timeout}", "tool")
            await _settle()

        self.assertEqual(endpoint.count("ctfd"), 2)
        self.assertEqual(endpoint.count("discord"), 2)
        self.assertFalse(manager._tasks)
        self.assertFalse(manager._pending)

    async def test_runner_cancellation_stops_notifications_before_draining(self) -> None:
        order: list[str] = []

        class RecordingIntegration:
            def notify(self, flag, tool_name):
                order.append("notify")

            def cancel_pending(self):
                order.append("cancel_pending")

            async def drain(self, timeout=15.0):
                order.append("drain")

        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "sample.txt"
            target.write_text("nothing here\n")
            runner = DayiRunner(
                target,
                re.compile(r"CTF\{[^}]{1,64}\}"),
                integration=cast(Any, RecordingIntegration()),
                workspace_parent=Path(directory),
            )
            started = asyncio.Event()

            async def blocked_phase():
                started.set()
                await asyncio.sleep(60)

            runner._run_concurrent_phase = blocked_phase  # type: ignore[method-assign]
            task = asyncio.create_task(runner.run_all())
            await started.wait()
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task

        self.assertEqual(order[-2:], ["cancel_pending", "drain"])

    async def test_queued_work_is_not_sent_while_children_clean_up(self) -> None:
        endpoint = _FakeEndpoint(gated=True)
        manager = _both_channels()
        cleanup_started = asyncio.Event()
        cleanup_release = asyncio.Event()

        async def source(context):
            del context
            return ToolResult(
                tool_name="source",
                command=["source"],
                return_code=0,
                stdout="",
                stderr="",
                flags_found=_decoys(20),
                elapsed_seconds=0.001,
            )

        async def slow(context) -> ToolResult:
            del context
            try:
                await asyncio.sleep(60)
            except asyncio.CancelledError:
                cleanup_started.set()
                await cleanup_release.wait()
                raise
            raise AssertionError("not reached")

        registry = PluginRegistry((
            ToolPlugin("source", PluginPhase.CONCURRENT, 1, source),
            ToolPlugin("slow", PluginPhase.CONCURRENT, 2, slow),
        ))
        with tempfile.TemporaryDirectory() as directory, patch(
            "dayi.integrations._run_urllib_post_isolated", endpoint
        ):
            target = Path(directory) / "sample.bin"
            target.write_bytes(b"fixture")
            runner = DayiRunner(
                target,
                re.compile(r"CTF\{[^}]{1,64}\}"),
                integration=manager,
                registry=registry,
                workspace_parent=Path(directory),
            )
            task = asyncio.create_task(runner.run_all())
            for _ in range(200):
                if endpoint.in_flight["ctfd"] == 2 and endpoint.in_flight["discord"] == 2:
                    break
                await asyncio.sleep(0.01)
            self.assertEqual(endpoint.in_flight["ctfd"], 2)
            task.cancel()
            await asyncio.wait_for(cleanup_started.wait(), timeout=5)
            # The scan is cancelled but a child is still cleaning up. Let the
            # in-flight requests finish: no queued flag may be sent now.
            endpoint.gate.set()
            await _settle(50)
            sent_during_cleanup = (endpoint.count("ctfd"), endpoint.count("discord"))
            cleanup_release.set()
            with self.assertRaises(asyncio.CancelledError):
                await task

        self.assertEqual(sent_during_cleanup, (2, 2))
        self.assertEqual((endpoint.count("ctfd"), endpoint.count("discord")), (2, 2))

    async def _cancel_during_sequential_cleanup(self, phase: PluginPhase):
        endpoint = _FakeEndpoint(gated=True)
        manager = _both_channels()
        cleanup_started = asyncio.Event()
        cleanup_release = asyncio.Event()

        async def source(context):
            del context
            return ToolResult(
                tool_name="source",
                command=["source"],
                return_code=0,
                stdout="",
                stderr="",
                flags_found=_decoys(20),
                elapsed_seconds=0.001,
            )

        async def slow(context) -> ToolResult:
            del context
            try:
                await asyncio.sleep(60)
            except asyncio.CancelledError:
                cleanup_started.set()
                await cleanup_release.wait()
                raise
            raise AssertionError("not reached")

        registry = PluginRegistry((
            ToolPlugin("source", PluginPhase.CONCURRENT, 1, source),
            ToolPlugin("slow", phase, 1, slow),
        ))
        with tempfile.TemporaryDirectory() as directory, patch(
            "dayi.integrations._run_urllib_post_isolated", endpoint
        ):
            target = Path(directory) / "sample.bin"
            target.write_bytes(b"fixture")
            runner = DayiRunner(
                target,
                re.compile(r"CTF\{[^}]{1,64}\}"),
                integration=manager,
                registry=registry,
                workspace_parent=Path(directory),
                full_scan=True,
            )
            task = asyncio.create_task(runner.run_all())
            for _ in range(200):
                if endpoint.in_flight["ctfd"] == 2 and endpoint.in_flight["discord"] == 2:
                    break
                await asyncio.sleep(0.01)
            self.assertEqual(endpoint.in_flight["ctfd"], 2)
            # Wait until the sequential plugin is running before cancelling.
            for _ in range(200):
                if runner._plugin_states.get("slow") == "started":
                    break
                await asyncio.sleep(0.01)
            self.assertEqual(runner._plugin_states.get("slow"), "started")
            task.cancel()
            await asyncio.wait_for(cleanup_started.wait(), timeout=5)
            endpoint.gate.set()
            await _settle(50)
            sent_during_cleanup = (endpoint.count("ctfd"), endpoint.count("discord"))
            # As with an inline await, the scan waits for the plugin's cleanup.
            self.assertFalse(task.done())
            cleanup_release.set()
            with self.assertRaises(asyncio.CancelledError):
                await task
        return sent_during_cleanup, (endpoint.count("ctfd"), endpoint.count("discord")), runner

    async def test_sequential_phase_cancellation_sends_no_queued_work(self) -> None:
        for phase in (PluginPhase.ARCHIVE, PluginPhase.MAIN_PRIMARY):
            with self.subTest(phase=phase.name):
                during, final, runner = await self._cancel_during_sequential_cleanup(phase)
                self.assertEqual(during, (2, 2))
                self.assertEqual(final, (2, 2))
                # The plugin's cleanup finished before the scan ended, as with
                # an inline await.
                report = runner._last_report
                assert report is not None
                self.assertEqual(report.scan_status, "cancelled")

    async def test_result_finished_just_before_cancellation_is_kept(self) -> None:
        endpoint = _FakeEndpoint()
        manager = _both_channels()
        holder: list[asyncio.Task] = []

        async def finishing(context):
            del context
            # The cancellation arrives right after the plugin has returned.
            asyncio.get_running_loop().call_soon(holder[0].cancel)
            return ToolResult(
                tool_name="finishing",
                command=["finishing"],
                return_code=0,
                stdout="",
                stderr="",
                flags_found=["CTF{real}"],
                elapsed_seconds=0.001,
            )

        with tempfile.TemporaryDirectory() as directory, patch(
            "dayi.integrations._run_urllib_post_isolated", endpoint
        ):
            target = Path(directory) / "sample.bin"
            target.write_bytes(b"fixture")
            runner = DayiRunner(
                target,
                re.compile(r"CTF\{[^}]{1,64}\}"),
                integration=manager,
                registry=PluginRegistry((
                    ToolPlugin("finishing", PluginPhase.ARCHIVE, 1, finishing),
                )),
                workspace_parent=Path(directory),
            )
            holder.append(asyncio.create_task(runner.run_all()))
            with self.assertRaises(asyncio.CancelledError):
                await holder[0]

        report = runner._last_report
        assert report is not None
        self.assertEqual(report.scan_status, "cancelled")
        self.assertEqual(report.all_flags, ["CTF{real}"])

    async def test_repeated_cancellation_is_forwarded_to_the_plugin(self) -> None:
        received: list[int] = []

        async def stubborn(context) -> ToolResult:
            del context
            try:
                await asyncio.sleep(60)
            except asyncio.CancelledError:
                received.append(1)
                try:
                    await asyncio.sleep(60)
                except asyncio.CancelledError:
                    received.append(2)
                raise
            raise AssertionError("not reached")

        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "sample.bin"
            target.write_bytes(b"fixture")
            runner = DayiRunner(
                target,
                re.compile(r"CTF\{[^}]{1,64}\}"),
                registry=PluginRegistry((
                    ToolPlugin("stubborn", PluginPhase.ARCHIVE, 1, stubborn),
                )),
                workspace_parent=Path(directory),
            )
            task = asyncio.create_task(runner.run_all())
            for _ in range(200):
                if runner._plugin_states.get("stubborn") == "started":
                    break
                await asyncio.sleep(0.01)
            task.cancel()
            await _settle()
            self.assertEqual(received, [1])
            self.assertFalse(task.done())
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=5)

        self.assertEqual(received, [1, 2])

    async def test_keyboard_interrupt_stops_notifications_before_draining(self) -> None:
        order: list[str] = []

        class RecordingIntegration:
            def notify(self, flag, tool_name):
                order.append("notify")

            def cancel_pending(self):
                order.append("cancel_pending")

            async def drain(self, timeout=15.0):
                order.append("drain")

        async def interrupted(context) -> ToolResult:
            del context
            raise KeyboardInterrupt

        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "sample.bin"
            target.write_bytes(b"fixture")
            runner = DayiRunner(
                target,
                re.compile(r"CTF\{[^}]{1,64}\}"),
                integration=cast(Any, RecordingIntegration()),
                registry=PluginRegistry((
                    ToolPlugin("interrupted", PluginPhase.ARCHIVE, 1, interrupted),
                )),
                workspace_parent=Path(directory),
            )
            with self.assertRaises(KeyboardInterrupt):
                await runner.run_all()

        self.assertEqual(order[-2:], ["cancel_pending", "drain"])

    async def test_runner_without_cancel_hook_still_drains(self) -> None:
        drained: list[bool] = []

        class LegacyIntegration:
            def notify(self, flag, tool_name):
                pass

            async def drain(self, timeout=15.0):
                drained.append(True)

        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "sample.txt"
            target.write_text("nothing here\n")
            runner = DayiRunner(
                target,
                re.compile(r"CTF\{[^}]{1,64}\}"),
                integration=cast(Any, LegacyIntegration()),
                workspace_parent=Path(directory),
            )

            async def blocked_phase():
                await asyncio.sleep(60)

            runner._run_concurrent_phase = blocked_phase  # type: ignore[method-assign]
            task = asyncio.create_task(runner.run_all())
            await _settle()
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task

        self.assertEqual(drained, [True])


class FailurePathTests(unittest.IsolatedAsyncioTestCase):
    async def test_failed_worker_start_never_sends_that_flag_later(self) -> None:
        endpoint = _FakeEndpoint()
        manager = _both_channels()
        with patch("dayi.integrations._run_urllib_post_isolated", endpoint):
            with patch(
                "dayi.integrations.asyncio.create_task",
                side_effect=RuntimeError("no loop"),
            ), self.assertLogs("dayi", level="WARNING"):
                manager.notify("CTF{lost}", "tool")
            self.assertFalse(manager._pending)
            manager.notify("CTF{next}", "tool")
            await manager.drain()

        sent = [call["submission"] for call in endpoint.calls["ctfd"]]
        self.assertEqual(sent, ["CTF{next}"])
        self.assertEqual(
            [(r.channel, r.attempted, r.error_category) for r in manager.delivery_results[:2]],
            [("ctfd", False, "internal"), ("discord", False, "internal")],
        )

    async def test_cancelled_drain_stops_everything(self) -> None:
        endpoint = _FakeEndpoint(gated=True)
        manager = _both_channels()
        with patch("dayi.integrations._run_urllib_post_isolated", endpoint):
            for flag in _decoys(3):
                manager.notify(flag, "tool")
            drain = asyncio.create_task(manager.drain())
            await _settle()
            drain.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await drain
            endpoint.gate.set()
            manager.notify("CTF{after-cancel}", "tool")
            await _settle(50)

        self.assertEqual((endpoint.count("ctfd"), endpoint.count("discord")), (2, 2))
        self.assertFalse(manager._pending)
        self.assertFalse([task for task in manager._tasks if not task.done()])

    async def test_externally_cancelled_workers_leave_nothing_to_send(self) -> None:
        endpoint = _FakeEndpoint(gated=True)
        manager = _both_channels()
        with patch("dayi.integrations._run_urllib_post_isolated", endpoint):
            for flag in _decoys(3):
                manager.notify(flag, "tool")
            await _settle()
            for task in tuple(manager._tasks):
                task.cancel()
            await _settle()
            with self.assertLogs("dayi", level="WARNING"):
                await manager.drain()
            endpoint.gate.set()
            manager.notify("CTF{later}", "tool")
            await _settle(50)
            await manager.drain()

        self.assertEqual((endpoint.count("ctfd"), endpoint.count("discord")), (2, 2))
        self.assertFalse(manager._pending)

    async def test_scheduled_request_does_not_start_after_cancellation(self) -> None:
        endpoint = _FakeEndpoint()
        manager = _both_channels()
        with patch(
            "dayi.integrations._run_urllib_post_isolated", endpoint
        ), self.assertLogs("dayi", level="WARNING") as captured:
            manager.notify("CTF{one}", "tool")
            # One loop step: the worker takes the flag and gather() schedules
            # both channel requests, which have not started yet.
            await asyncio.sleep(0)
            self.assertFalse(manager._pending)
            self.assertEqual(endpoint.count("ctfd") + endpoint.count("discord"), 0)
            manager.cancel_pending()
            await manager.drain()

        self.assertEqual(endpoint.count("ctfd") + endpoint.count("discord"), 0)
        self.assertEqual(manager.delivery_results, ())
        self.assertIn("başlamadan bırakılan gönderim: 2", "\n".join(captured.output))
        # The count is reported once, not again by a later drain.
        with self.assertNoLogs("dayi", level="WARNING"):
            await manager.drain()

    async def test_drain_timeout_counts_requests_that_never_started(self) -> None:
        endpoint = _FakeEndpoint()
        manager = _both_channels()
        with patch(
            "dayi.integrations._run_urllib_post_isolated", endpoint
        ), self.assertLogs("dayi", level="WARNING") as captured:
            manager.notify("CTF{one}", "tool")
            await asyncio.sleep(0)
            await manager.drain(timeout=0)

        self.assertEqual(endpoint.count("ctfd") + endpoint.count("discord"), 0)
        self.assertIn("başlamadan bırakılan gönderim: 2", "\n".join(captured.output))

    async def test_drain_timeout_keeps_finished_channel_results(self) -> None:
        endpoint = _FakeEndpoint(gated=True, gated_channels=("discord",))
        manager = _both_channels()
        with patch(
            "dayi.integrations._run_urllib_post_isolated", endpoint
        ), self.assertLogs("dayi", level="WARNING") as captured:
            manager.notify("CTF{one}", "tool")
            await manager.drain(timeout=0.05)

        # CTFd finished before the deadline; only the Discord request was cut.
        self.assertEqual(
            [(r.channel, r.success) for r in manager.delivery_results],
            [("ctfd", True)],
        )
        self.assertIn(
            "sıradaki 0 gönderim yapılmadı, 1 gönderim yarıda kesildi",
            "\n".join(captured.output),
        )

    async def test_drain_timeout_reports_dropped_work_without_secrets(self) -> None:
        endpoint = _FakeEndpoint(gated=True)
        manager = _both_channels()
        with patch(
            "dayi.integrations._run_urllib_post_isolated", endpoint
        ), self.assertLogs("dayi", level="WARNING") as captured:
            for flag in _decoys(3):
                manager.notify(flag, "tool")
            await manager.drain(timeout=0.05)

        rendered = "\n".join(captured.output)
        # One flag (two requests) queued, two flags (four requests) in flight.
        self.assertIn("sıradaki 2 gönderim yapılmadı, 4 gönderim yarıda kesildi", rendered)
        for secret in _SECRETS + ("decoy_",):
            self.assertNotIn(secret, rendered)


class IsolationTests(unittest.IsolatedAsyncioTestCase):
    async def test_simultaneous_scans_have_independent_budgets(self) -> None:
        endpoints = (_FakeEndpoint(), _FakeEndpoint())
        managers = (_both_channels(), _both_channels())

        async def scan(manager, endpoint, prefix):
            for flag in _decoys(prefix=prefix):
                manager.notify(flag, "tool")
                await asyncio.sleep(0)
            await manager.drain()

        async def routed(url, payload, *args, **kwargs):
            # Each manager owns its own channel URLs in real use; route by
            # the flag prefix so both scans share one patched function.
            text = str(payload)
            endpoint = endpoints[0] if "first_" in text else endpoints[1]
            return await endpoint(url, payload, *args, **kwargs)

        with patch("dayi.integrations._run_urllib_post_isolated", routed):
            await asyncio.gather(
                scan(managers[0], endpoints[0], "first"),
                scan(managers[1], endpoints[1], "second"),
            )

        for endpoint in endpoints:
            self.assertEqual(endpoint.count("ctfd"), 5)
            self.assertEqual(endpoint.count("discord"), 10)
            self.assertLessEqual(endpoint.max_in_flight["ctfd"], 2)
            self.assertLessEqual(endpoint.max_in_flight["discord"], 2)

    async def test_a_fresh_scan_gets_a_fresh_budget(self) -> None:
        environment = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith(("DAYI_CTFD_", "DAYI_DISCORD_", "DAYI_CHALLENGE_"))
        }
        totals = []
        for _ in range(2):
            endpoint = _FakeEndpoint()
            with patch.dict(os.environ, environment, clear=True), patch(
                "dayi.integrations._resolve_aiohttp", return_value=None
            ):
                manager = build_integration(
                    webhook_url=_WEBHOOK_URL,
                    ctfd_url=_CTFD_URL,
                    ctfd_token=_CTFD_TOKEN,
                    challenge_id=7,
                )
            assert manager is not None
            with patch("dayi.integrations._run_urllib_post_isolated", endpoint):
                for flag in _decoys(30):
                    manager.notify(flag, "tool")
                await manager.drain()
            totals.append((endpoint.count("ctfd"), endpoint.count("discord")))

        self.assertEqual(totals, [(5, 10), (5, 10)])

    async def test_missing_or_incomplete_integrations_send_nothing(self) -> None:
        environment = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith(("DAYI_CTFD_", "DAYI_DISCORD_", "DAYI_CHALLENGE_"))
        }
        with patch.dict(os.environ, environment, clear=True):
            self.assertIsNone(build_integration())
        endpoint = _FakeEndpoint()
        with patch("dayi.integrations._resolve_aiohttp", return_value=None):
            manager = IntegrationManager(ctfd_url=_CTFD_URL, ctfd_token=_CTFD_TOKEN)
        with patch("dayi.integrations._run_urllib_post_isolated", endpoint):
            for flag in _decoys(20):
                manager.notify(flag, "tool")
            await manager.drain()
        self.assertEqual(endpoint.count("ctfd") + endpoint.count("discord"), 0)
        self.assertEqual(manager.suppressed_deliveries, {"ctfd": 0, "discord": 0})
        self.assertFalse(manager._pending)


class SuppressionReportingTests(unittest.IsolatedAsyncioTestCase):
    async def test_suppression_is_reported_once_without_secrets(self) -> None:
        endpoint = _FakeEndpoint()
        manager = _both_channels()
        with patch(
            "dayi.integrations._run_urllib_post_isolated", endpoint
        ), self.assertLogs("dayi", level="WARNING") as captured:
            for flag in _decoys():
                manager.notify(flag, "tool")
            await manager.drain()

        warnings = [line for line in captured.output if "sınır" in line]
        # One notice per channel when its budget runs out, one summary.
        self.assertEqual(len(warnings), 3)
        rendered = "\n".join(captured.output)
        self.assertIn("295", rendered)
        self.assertIn("290", rendered)
        for secret in _SECRETS + ("decoy_",):
            self.assertNotIn(secret, rendered)


class RunnerRegressionTests(unittest.IsolatedAsyncioTestCase):
    """TM-C01 reproduction: 300 distinct decoy flags in one text file."""

    async def _scan(self, *, full_scan: bool):
        endpoint = _FakeEndpoint()
        manager = _both_channels()
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "decoys.txt"
            target.write_text("\n".join(_decoys()) + "\n")
            runner = DayiRunner(
                target,
                re.compile(r"CTF\{[^}]{1,64}\}"),
                integration=manager,
                workspace_parent=Path(directory),
                full_scan=full_scan,
            )
            with patch("dayi.integrations._run_urllib_post_isolated", endpoint):
                report = await runner.run_all()
        return endpoint, manager, report

    async def test_default_mode_decoys_are_capped_and_kept_locally(self) -> None:
        endpoint, manager, report = await self._scan(full_scan=False)

        self.assertEqual(endpoint.count("ctfd"), 5)
        self.assertEqual(endpoint.count("discord"), 10)
        self.assertLessEqual(endpoint.max_in_flight["ctfd"], 2)
        self.assertLessEqual(endpoint.max_in_flight["discord"], 2)
        self.assertEqual(set(report.all_flags), set(_decoys()))
        self.assertEqual(manager.suppressed_deliveries, {"ctfd": 295, "discord": 290})

    async def test_full_scan_decoys_are_capped_and_kept_locally(self) -> None:
        endpoint, manager, report = await self._scan(full_scan=True)

        self.assertEqual(endpoint.count("ctfd"), 5)
        self.assertEqual(endpoint.count("discord"), 10)
        self.assertLessEqual(endpoint.max_in_flight["ctfd"], 2)
        self.assertLessEqual(endpoint.max_in_flight["discord"], 2)
        self.assertEqual(set(report.all_flags), set(_decoys()))
        self.assertEqual(report.scan_status, "completed")


if __name__ == "__main__":
    unittest.main()
