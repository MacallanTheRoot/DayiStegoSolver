"""Bounded properties for per-scan notification budgets (T3.11)."""

import asyncio
from unittest.mock import patch

import pytest

from dayi.integrations import (
    CTFD_MAX_ATTEMPTS_PER_SCAN,
    Channel,
    DISCORD_MAX_ATTEMPTS_PER_SCAN,
    MAX_CONCURRENT_REQUESTS_PER_CHANNEL,
    IntegrationManager,
)
from tests.test_notification_limits import _FakeEndpoint

hypothesis = pytest.importorskip("hypothesis")
st = hypothesis.strategies
given = hypothesis.given
bounded = hypothesis.settings(
    max_examples=60, derandomize=True, database=None, deadline=None, print_blob=True
)


@bounded
@given(
    st.lists(st.integers(min_value=0, max_value=40), max_size=80),
    st.booleans(),
    st.booleans(),
    st.sampled_from(["ok", "network", "timeout", "rejected"]),
)
def test_attempts_never_exceed_budget_or_concurrency(indices, ctfd, discord, outcome):
    flags = [f"CTF{{p_{index}}}" for index in indices]
    distinct = len(set(flags))

    async def scenario():
        endpoint = _FakeEndpoint(outcome=outcome)
        with patch("dayi.integrations._resolve_aiohttp", return_value=None):
            manager = IntegrationManager(
                webhook_url="https://discord.invalid/hook" if discord else "",
                ctfd_url="https://ctfd.invalid" if ctfd else "",
                ctfd_token="t" if ctfd else "",
                challenge_id=1 if ctfd else 0,
            )
        with patch("dayi.integrations._run_urllib_post_isolated", endpoint):
            for flag in flags:
                manager.notify(flag, "tool")
            await manager.drain()
        return endpoint, manager

    endpoint, manager = asyncio.run(scenario())

    cases: tuple[tuple[bool, Channel, int], ...] = (
        (ctfd, "ctfd", CTFD_MAX_ATTEMPTS_PER_SCAN),
        (discord, "discord", DISCORD_MAX_ATTEMPTS_PER_SCAN),
    )
    for enabled, channel, cap in cases:
        expected = min(cap, distinct) if enabled else 0
        assert endpoint.count(channel) == expected
        assert manager.suppressed_deliveries[channel] == (
            max(0, distinct - cap) if enabled else 0
        )
        assert endpoint.max_in_flight[channel] <= MAX_CONCURRENT_REQUESTS_PER_CHANNEL
    assert not manager._pending
    assert not manager._tasks
