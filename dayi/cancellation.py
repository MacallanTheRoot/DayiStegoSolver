"""
dayi/cancellation.py
~~~~~~~~~~~~~~~~~~~~
Cooperative cancellation for blocking work that runs in a worker thread.

asyncio cannot stop a running thread: cancelling a task that awaits
``asyncio.to_thread`` returns control to the caller while the thread keeps
running. ``run_cancellable_thread`` gives each operation its own
``threading.Event``. When the awaiting task is cancelled, it sets the event
and re-raises the cancellation only after the worker has returned, so the
worker never touches files, workspaces or result lists after the caller has
moved on (for example to workspace cleanup).

How quickly the worker returns depends on how often it calls
``check_cancelled``. Nothing interrupts a single blocking call (one bounded
read or write, one directory listing, one native decoder call, one bounded
regex worker call): cancellation waits for it. A worker that never reaches a
checkpoint therefore delays cancellation until it returns.
"""
from __future__ import annotations

import asyncio
import contextvars
import threading
from typing import Callable, TypeVar

_T = TypeVar("_T")


class WorkCancelled(Exception):
    """Raised inside a worker thread whose operation was cancelled."""


def check_cancelled(cancel_event: threading.Event | None) -> None:
    """Raise ``WorkCancelled`` when ``cancel_event`` is set."""
    if cancel_event is not None and cancel_event.is_set():
        raise WorkCancelled


async def run_cancellable_thread(work: Callable[[threading.Event], _T]) -> _T:
    """Run ``work(cancel_event)`` in a thread and stop it on cancellation.

    The event is set only when the awaiting task is cancelled. The
    ``CancelledError`` is re-raised after the worker has returned; its result
    or exception is then discarded. Bound the work with a deadline inside
    the worker rather than wrapping this call in ``asyncio.wait_for``: on
    Python 3.10 and 3.11 a second cancellation during ``wait_for``'s timeout
    cleanup returns without waiting for the worker.
    """
    cancel_event = threading.Event()
    loop = asyncio.get_running_loop()
    # A plain executor future, not a Task: asyncio.run() cancels all Tasks at
    # shutdown (e.g. on Ctrl+C), which would mark a Task-wrapped worker done
    # while its thread is still running.
    context = contextvars.copy_context()

    def run() -> _T:
        return context.run(work, cancel_event)

    worker = loop.run_in_executor(None, run)
    try:
        return await asyncio.shield(worker)
    except asyncio.CancelledError:
        cancel_event.set()
        while not worker.done():
            try:
                await asyncio.wait({worker})
            except asyncio.CancelledError:
                # Already cancelling: keep waiting so the worker cannot
                # outlive its caller, then propagate the cancellation once.
                continue
        if not worker.cancelled():
            worker.exception()  # retrieved; the late outcome is discarded
        raise
