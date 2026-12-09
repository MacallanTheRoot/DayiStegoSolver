"""Byte snapshots of the three CLI presentation modes."""

import logging
import sys
from functools import partial
from pathlib import Path

import pytest

from dayi import __version__, cli
from dayi.reporter import ToolResult
from dayi.runner import DayiRunner
from dayi.tools._plugin import PluginContext, PluginPhase, PluginRegistry, ToolPlugin


_SNAPSHOTS = Path(__file__).with_name("snapshots")


@pytest.mark.parametrize(("mode", "options"), [
    ("tr", ()), ("neutral", ("--neutral",)), ("en", ("--lang", "en")),
])
@pytest.mark.parametrize("scenario", ["found", "empty", "missing"])
def test_scan_stdout_snapshot(
    mode: str, options: tuple[str, ...], scenario: str, tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("DAYI_LANG", raising=False)
    target = tmp_path / "sample.txt"
    if scenario != "missing":
        target.write_text("synthetic", encoding="utf-8")

    async def tool(_context: PluginContext) -> ToolResult:
        flags = ["CTF{sample}"] if scenario == "found" else []
        return ToolResult("fixture", [], 0, "", "", flags, 0.0)

    registry = PluginRegistry((ToolPlugin("fixture", PluginPhase.CONCURRENT, 1, tool),))
    monkeypatch.setattr(cli, "DayiRunner", partial(DayiRunner, registry=registry))
    monkeypatch.setattr(cli, "build_integration", lambda **_kwargs: None)
    monkeypatch.setattr(sys, "argv", [
        "dayi", "scan", str(target), "--output", str(tmp_path / "report"), *options,
    ])

    logger = logging.getLogger("dayi")
    handlers, level, propagate = tuple(logger.handlers), logger.level, logger.propagate
    for handler in handlers:
        logger.removeHandler(handler)
    try:
        with pytest.raises(SystemExit) as exc:
            cli.main()
    finally:
        for handler in tuple(logger.handlers):
            logger.removeHandler(handler)
            handler.close()
        for handler in handlers:
            logger.addHandler(handler)
        logger.setLevel(level)
        logger.propagate = propagate

    output = capsys.readouterr()
    assert exc.value.code == (1 if scenario == "missing" else 0)
    assert output.err == ""
    actual = output.out.replace(str(tmp_path.resolve()), "<sample-dir>")
    expected = (_SNAPSHOTS / f"scan-{mode}-{scenario}.txt").read_bytes()
    assert actual.encode("utf-8") == expected.replace(b"<version>", __version__.encode("ascii"))
