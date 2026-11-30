"""
dayi/integrations.py
~~~~~~~~~~~~~~~~~~~~~
Real-time flag notification and auto-submission integration for Dayı v3.0.

One native transport is selected when the manager is created:
  Priority 1 — aiohttp : direct asynchronous HTTP
  Priority 2 — urllib  : stdlib HTTP in a killable isolated worker

Public API:
  IntegrationManager(webhook, ctfd_url, ctfd_token, challenge_id, challenge_name)
  integration.notify(flag, tool_name)  ← fire-and-forget, never blocks caller
  integration.cancel_pending()         ← scan cancelled: send nothing new
  await integration.drain()            ← flush pending deliveries at end of scan

Design principles:
  - notify() is synchronous and returns immediately: it queues the delivery
    for a small, fixed pool of worker tasks so it never blocks the analysis
    pipeline.
  - Duplicate flags are tracked in a set(); each unique flag is dispatched
    at most once across all notification channels.
  - Each manager serves one scan and has a fixed attempt budget per channel
    (CTFd 5, Discord 10) and at most 2 requests in flight per channel. Flags
    beyond the budget stay in the local report and are counted, not queued.
  - All network errors are caught and logged — an unreachable Discord webhook
    or an invalid CTFd token must never crash or stall the steganography scan.
"""
import asyncio
import importlib
import ipaddress
import json
import logging
import os
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Callable, Literal, Optional

from dayi import __version__
from dayi.tools._base import async_run_isolated

logger = logging.getLogger("dayi")


NOTIFICATION_TOTAL_TIMEOUT = 10.0
NOTIFICATION_CONNECT_TIMEOUT = 5.0
NOTIFICATION_READ_TIMEOUT = 5.0
URLLIB_REQUEST_TIMEOUT = 10.0
CTFD_RESPONSE_LIMIT = 64 * 1024
URLLIB_WORKER_RESPONSE_LIMIT = 128 * 1024
# Per-scan delivery budgets (T3.11, TM-C01). One attempt is one request to
# the service. Failed deliveries are not retried; a future retry would have
# to reserve its own attempt from the same budget.
CTFD_MAX_ATTEMPTS_PER_SCAN = 5
DISCORD_MAX_ATTEMPTS_PER_SCAN = 10
MAX_CONCURRENT_REQUESTS_PER_CHANNEL = 2
_CTFD_ATTEMPT_PATH = "/api/v1/challenges/attempt"
_DEFAULT_CHALLENGE_NAME = "Dayı Auto-Solve"


Channel = Literal["ctfd", "discord"]
ErrorCategory = Literal[
    "configuration",
    "timeout",
    "network",
    "rejected",
    "invalid-response",
    "internal",
]
ConfigurationState = Literal["configured", "incomplete", "invalid", "not-configured"]


@dataclass(frozen=True)
class DeliveryResult:
    """Secret-free outcome of one notification channel attempt."""

    channel: Channel
    attempted: bool
    success: bool
    status_code: int | None
    error_category: ErrorCategory | None


@dataclass(frozen=True)
class NotificationConfiguration:
    """Selected CLI/environment notification values before URL validation."""

    webhook_url: str
    ctfd_url: str
    ctfd_token: str
    challenge_id: int
    challenge_name: str


@dataclass(frozen=True)
class NativeNotificationDiagnostic:
    """Secret-free, network-free notification capability status."""

    transport: Literal["aiohttp", "urllib"]
    ctfd_status: ConfigurationState
    discord_status: ConfigurationState


@dataclass(frozen=True)
class _HttpResponse:
    """Bounded native HTTP response data used by the urllib transport."""

    status_code: int
    body: bytes | None
    body_oversized: bool


def _environment_text(name: str) -> str | None:
    value = os.environ.get(name)
    if value is None or not value.strip():
        return None
    return value.strip()


def _select_text(cli_value: str | None, environment_name: str, default: str = "") -> str:
    if cli_value is not None:
        return cli_value.strip()
    return _environment_text(environment_name) or default


def select_notification_configuration(
    *,
    webhook_url: str | None = None,
    ctfd_url: str | None = None,
    ctfd_token: str | None = None,
    challenge_id: int | None = None,
    challenge_name: str | None = None,
) -> NotificationConfiguration:
    """Apply per-field CLI, environment, and default precedence once."""
    selected_challenge_id = challenge_id
    if selected_challenge_id is None:
        raw_challenge_id = _environment_text("DAYI_CTFD_CHALLENGE_ID")
        if raw_challenge_id is None:
            selected_challenge_id = 0
        else:
            try:
                selected_challenge_id = int(raw_challenge_id)
            except ValueError:
                selected_challenge_id = 0
                logger.warning(
                    "[integrations] DAYI_CTFD_CHALLENGE_ID geçersiz; "
                    "CTFd kanalı devre dışı bırakılabilir."
                )

    return NotificationConfiguration(
        webhook_url=_select_text(webhook_url, "DAYI_DISCORD_WEBHOOK_URL"),
        ctfd_url=_select_text(ctfd_url, "DAYI_CTFD_URL"),
        ctfd_token=_select_text(ctfd_token, "DAYI_CTFD_TOKEN"),
        challenge_id=selected_challenge_id,
        challenge_name=_select_text(
            challenge_name,
            "DAYI_CHALLENGE_NAME",
            _DEFAULT_CHALLENGE_NAME,
        ),
    )


_CTFD_PLAIN_HTTP_REJECTED = (
    "plain HTTP to a non-loopback host would send the token unencrypted; "
    "use HTTPS or pass --ctfd-allow-http"
)
_LOOPBACK_HOSTNAMES = frozenset({"localhost"})
_IPV6_LOOPBACK = ipaddress.IPv6Address("::1")


def is_loopback_host(hostname: str | None) -> bool:
    """Return whether a URL hostname is a literal loopback destination.

    Only the exact name ``localhost``, IPv4 addresses in 127.0.0.0/8 written
    as four decimal octets, and the IPv6 address ``::1`` count. Names are
    never resolved, and look-alikes (``localhost.example``, ``127.1``,
    ``0x7f000001``, IPv4-mapped or zone-scoped IPv6) are not loopback.
    """
    if not hostname or not hostname.isascii():
        return False
    host = hostname.lower()
    if host in _LOOPBACK_HOSTNAMES:
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address):
        return address.scope_id is None and address == _IPV6_LOOPBACK
    return address.is_loopback


def _netloc_matches_hostname(parsed: urllib.parse.SplitResult) -> bool:
    """Check that the host written in the netloc is exactly the parsed host.

    Older CPython patch releases (before the CVE-2024-11168 fix) parse
    ``http://evil.example[::1]`` with hostname ``::1``. Requiring the written
    host to equal the parsed one keeps such URLs from being classified by a
    host they will not connect to.
    """
    host_part = parsed.netloc.rpartition("@")[2]
    if host_part.startswith("["):
        end = host_part.find("]")
        if end < 0:
            return False
        written = host_part[1:end]
        remainder = host_part[end + 1:]
        if remainder and not remainder.startswith(":"):
            return False
    else:
        if "[" in host_part or "]" in host_part:
            return False
        written = host_part.partition(":")[0]
    # urlsplit lowercases only up to a "%" (zone ID), so compare both sides
    # case-insensitively; the check is structural, not about case.
    return written.lower() == (parsed.hostname or "").lower()


def _normalize_notification_url(
    value: str,
    channel: Channel,
    *,
    allow_http: bool = False,
) -> tuple[str, str | None]:
    """Validate and normalize one endpoint without network access.

    CTFd requires HTTPS, except for loopback destinations or when the caller
    passes ``allow_http`` (the ``--ctfd-allow-http`` opt-in). Discord always
    requires HTTPS.
    """
    candidate = value.strip()
    if not candidate:
        return "", None
    if any(character.isspace() or ord(character) < 32 for character in candidate):
        return "", "whitespace or control characters are not allowed"

    try:
        parsed = urllib.parse.urlsplit(candidate)
        hostname = parsed.hostname
        _ = parsed.port
    except ValueError:
        return "", "the URL is malformed"

    allowed_schemes = {"http", "https"} if channel == "ctfd" else {"https"}
    if parsed.scheme.lower() not in allowed_schemes:
        return "", "the URL scheme is not allowed"
    if not hostname:
        return "", "a hostname is required"
    if not _netloc_matches_hostname(parsed):
        return "", "the host part of the URL is ambiguous"
    if parsed.username is not None or parsed.password is not None:
        return "", "userinfo is not allowed"
    if parsed.query or "?" in candidate:
        return "", "query strings are not allowed"
    if parsed.fragment or "#" in candidate:
        return "", "fragments are not allowed"

    if channel == "ctfd" and not hostname.isascii():
        # IDNA would map look-alikes such as full-width digits onto other
        # hosts; require the ASCII (punycode) form instead of guessing.
        return "", "the hostname must be ASCII (use the punycode form)"
    if (
        channel == "ctfd"
        and parsed.scheme.lower() == "http"
        and not allow_http
        and not is_loopback_host(hostname)
    ):
        return "", _CTFD_PLAIN_HTTP_REJECTED

    path = parsed.path
    if channel == "ctfd":
        path = path.rstrip("/")
        if path.endswith(_CTFD_ATTEMPT_PATH):
            return "", "the CTFd base URL must not include the submission endpoint"

    normalized = urllib.parse.urlunsplit(
        (parsed.scheme.lower(), parsed.netloc, path, "", "")
    )
    return normalized, None


def _resolve_aiohttp() -> object | None:
    """Return a usable optional aiohttp module, or select stdlib fallback."""
    try:
        module = importlib.import_module("aiohttp")
        if not callable(getattr(module, "ClientSession", None)):
            raise AttributeError("ClientSession is unavailable")
        if not callable(getattr(module, "ClientTimeout", None)):
            raise AttributeError("ClientTimeout is unavailable")
        return module
    except Exception:
        logger.debug("[integrations] aiohttp kullanılamıyor; urllib seçildi.")
        return None


def detect_notification_transport() -> Literal["aiohttp", "urllib"]:
    """Return the runtime-preferred usable native transport label."""
    return "aiohttp" if _resolve_aiohttp() is not None else "urllib"


def inspect_native_notification_configuration(
    environment: Mapping[str, str] | None = None,
) -> NativeNotificationDiagnostic:
    """Inspect notification environment configuration without exposing values."""
    active_environment = os.environ if environment is None else environment

    def selected(name: str) -> str | None:
        value = active_environment.get(name)
        if value is None or not value.strip():
            return None
        return value.strip()

    ctfd_url = selected("DAYI_CTFD_URL")
    ctfd_token = selected("DAYI_CTFD_TOKEN")
    raw_challenge_id = selected("DAYI_CTFD_CHALLENGE_ID")
    ctfd_values_present = any((ctfd_url, ctfd_token, raw_challenge_id))
    if not ctfd_values_present:
        ctfd_status: ConfigurationState = "not-configured"
    else:
        normalized_ctfd_url, ctfd_url_error = _normalize_notification_url(
            ctfd_url or "", "ctfd"
        )
        try:
            parsed_challenge_id = (
                int(raw_challenge_id) if raw_challenge_id is not None else None
            )
        except ValueError:
            parsed_challenge_id = -1
        if ctfd_url_error is not None or (
            parsed_challenge_id is not None and parsed_challenge_id <= 0
        ):
            ctfd_status = "invalid"
        elif not (
            normalized_ctfd_url
            and ctfd_token
            and parsed_challenge_id is not None
        ):
            ctfd_status = "incomplete"
        else:
            ctfd_status = "configured"

    webhook_url = selected("DAYI_DISCORD_WEBHOOK_URL")
    if webhook_url is None:
        discord_status: ConfigurationState = "not-configured"
    else:
        normalized_webhook, webhook_error = _normalize_notification_url(
            webhook_url, "discord"
        )
        discord_status = (
            "configured"
            if normalized_webhook and webhook_error is None
            else "invalid"
        )

    return NativeNotificationDiagnostic(
        transport=detect_notification_transport(),
        ctfd_status=ctfd_status,
        discord_status=discord_status,
    )


# ---------------------------------------------------------------------------
# Native HTTP helpers
# ---------------------------------------------------------------------------


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject redirects without changing urllib's process-global opener."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        del req, fp, code, msg, headers, newurl
        return None


def _urllib_post_json(
    url: str,
    payload: dict,
    extra_headers: dict | None = None,
    read_response_body: bool = False,
) -> _HttpResponse:
    """
    Blocking HTTP POST with a JSON body via stdlib urllib.

    Intended to run in a killable isolated process. Network errors propagate
    to the async boundary for safe categorization.

    Args:
        url:           Target URL.
        payload:       Dictionary to serialize as the JSON body.
        extra_headers: Optional additional HTTP headers.

    Returns bounded response metadata. The body is read only for CTFd.
    """
    body = json.dumps(payload).encode("utf-8")
    req  = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    if extra_headers:
        for key, val in extra_headers.items():
            req.add_header(key, val)
    handlers: list[urllib.request.BaseHandler] = [_NoRedirectHandler()]
    if is_loopback_host(urllib.parse.urlsplit(url).hostname):
        # Loopback is always contacted directly, never through a proxy from
        # the environment, so a plain-HTTP token cannot leave the machine.
        handlers.append(urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(req, timeout=URLLIB_REQUEST_TIMEOUT) as resp:  # noqa: S310
            response_body = None
            oversized = False
            if read_response_body:
                response_body = resp.read(CTFD_RESPONSE_LIMIT + 1)
                oversized = len(response_body) > CTFD_RESPONSE_LIMIT
            return _HttpResponse(resp.status, response_body, oversized)
    except urllib.error.HTTPError as exc:
        return _HttpResponse(exc.code, None, False)


async def _run_urllib_post_isolated(
    url: str,
    payload: dict,
    extra_headers: dict | None,
    read_response_body: bool,
    *,
    timeout: float = NOTIFICATION_TOTAL_TIMEOUT,
    worker: Callable[..., _HttpResponse] | None = None,
) -> _HttpResponse:
    """Run one urllib request under a genuine killable total deadline."""
    selected_worker = _urllib_post_json if worker is None else worker
    return await async_run_isolated(
        selected_worker,
        url,
        payload,
        extra_headers,
        read_response_body,
        timeout=max(0.01, timeout),
        max_response_bytes=URLLIB_WORKER_RESPONSE_LIMIT,
    )


async def _read_aiohttp_body_bounded(response) -> tuple[bytes | None, bool]:
    """Read no more than the configured CTFd response limit plus one byte."""
    chunks: list[bytes] = []
    remaining = CTFD_RESPONSE_LIMIT + 1
    while remaining > 0:
        chunk = await response.content.read(min(8192, remaining))
        if not chunk:
            break
        if not isinstance(chunk, bytes):
            return None, False
        chunks.append(chunk)
        remaining -= len(chunk)
    body = b"".join(chunks)
    return body, len(body) > CTFD_RESPONSE_LIMIT


def _ctfd_delivery_result(
    status_code: int,
    body: bytes | None,
    body_oversized: bool,
) -> DeliveryResult:
    """Apply identical bounded CTFd response semantics to both transports."""
    if not 200 <= status_code < 300:
        return DeliveryResult("ctfd", True, False, status_code, "rejected")
    if body is None or body_oversized:
        return DeliveryResult("ctfd", True, False, status_code, "invalid-response")
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return DeliveryResult("ctfd", True, False, status_code, "invalid-response")
    if not isinstance(payload, dict):
        return DeliveryResult("ctfd", True, False, status_code, "invalid-response")
    data = payload.get("data")
    if not isinstance(data, dict) or not isinstance(data.get("status"), str):
        return DeliveryResult("ctfd", True, False, status_code, "invalid-response")
    if data["status"] != "correct":
        return DeliveryResult("ctfd", True, False, status_code, "rejected")
    return DeliveryResult("ctfd", True, True, status_code, None)


# ---------------------------------------------------------------------------
# IntegrationManager
# ---------------------------------------------------------------------------

class IntegrationManager:
    """
    Coordinates real-time flag notification and CTFd auto-submission.

    Instantiated once per scan from CLI arguments via build_integration().
    Each found flag is dispatched through notify(), which queues it for a
    bounded worker pool and returns immediately. Call drain() at the end of the
    scan to flush any in-flight tasks before writing the final report.

    Duplicate flag suppression: each unique flag string is dispatched to
    external services at most once, regardless of how many tools find it.

    Budgets belong to the manager, so use one manager per scan: a manager
    reused for another scan shares the remaining budget, and after
    cancel_pending() or a drain timeout it sends nothing more.

    Attributes:
        webhook_url:    Discord incoming webhook URL (empty = disabled).
        ctfd_url:       CTFd base URL (empty = disabled).
        ctfd_token:     CTFd API token.
        challenge_id:   CTFd challenge ID to submit flags against (0 = disabled).
        challenge_name: Human-readable challenge name shown in Discord embed.
    """

    def __init__(
        self,
        webhook_url: str = "",
        ctfd_url: str = "",
        ctfd_token: str = "",
        challenge_id: int = 0,
        challenge_name: str = "Dayı Auto-Solve",
        ctfd_allow_http: bool = False,
    ) -> None:
        normalized_ctfd_url, ctfd_url_error = _normalize_notification_url(
            ctfd_url, "ctfd", allow_http=ctfd_allow_http
        )
        normalized_webhook_url, webhook_url_error = _normalize_notification_url(
            webhook_url, "discord"
        )
        self.webhook_url = normalized_webhook_url
        # Read-only after validation (see the ctfd_url property): changing it
        # later would bypass the transport policy.
        self._ctfd_url = normalized_ctfd_url
        self.ctfd_token = ctfd_token.strip()
        self.challenge_id = challenge_id
        self.challenge_name = challenge_name or _DEFAULT_CHALLENGE_NAME
        self._aiohttp = _resolve_aiohttp()
        self._transport = "aiohttp" if self._aiohttp is not None else "urllib"

        # Worker tasks (never more than MAX_CONCURRENT_REQUESTS_PER_CHANNEL);
        # each delivers one queued flag at a time — needed for drain()
        self._tasks: set[asyncio.Task] = set()
        # Queued deliveries. Every entry holds an already reserved attempt,
        # so the queue can never outgrow the attempt budgets.
        self._pending: deque[tuple[str, str, tuple[Channel, ...]]] = deque()
        self._attempt_limits: dict[Channel, int] = {
            "ctfd": CTFD_MAX_ATTEMPTS_PER_SCAN,
            "discord": DISCORD_MAX_ATTEMPTS_PER_SCAN,
        }
        self._attempts_reserved: dict[Channel, int] = {"ctfd": 0, "discord": 0}
        self._suppressed: dict[Channel, int] = {"ctfd": 0, "discord": 0}
        self._reported_suppressed: dict[Channel, int] = {"ctfd": 0, "discord": 0}
        # Set when the scan is cancelled or drain gives up: nothing new starts.
        self._closed = False
        # Channel requests that have entered the transport and not finished.
        self._requests_in_flight = 0
        # Channel requests skipped at the transport gate after closing.
        self._skipped_after_close = 0

        # Duplicate submission guard — flags already dispatched this scan
        self._sent_flags: set[str] = set()
        self._delivery_results: list[DeliveryResult] = []

        ctfd_requested = bool(ctfd_url or ctfd_token or challenge_id)
        if ctfd_url_error == _CTFD_PLAIN_HTTP_REJECTED:
            logger.warning(
                "[integrations] Uzak CTFd adresi şifresiz HTTP kullanıyor; token "
                "ağda açık metin gider, bu yüzden reddettim. HTTPS kullan ya da "
                "riski bilerek --ctfd-allow-http ver. CTFd kanalı devre dışı."
            )
        elif ctfd_url_error is not None:
            logger.warning(
                f"[integrations] CTFd URL geçersiz ({ctfd_url_error}); "
                "CTFd kanalı devre dışı."
            )
        elif self._ctfd_configured() and self.ctfd_url.startswith("http://"):
            if is_loopback_host(urllib.parse.urlsplit(self.ctfd_url).hostname):
                logger.info(
                    "[integrations] CTFd bu makinede (loopback) şifresiz HTTP "
                    "ile çalışıyor; proxy kullanılmadan doğrudan bağlanıyorum."
                )
            else:
                logger.warning(
                    "[integrations] --ctfd-allow-http açık: uzak CTFd'ye şifresiz "
                    "HTTP ile bağlanıyorum; token ve flag'ler ağda açık metin gider."
                )
        if ctfd_requested and not self._ctfd_configured():
            logger.warning(
                "[integrations] CTFd yapılandırması eksik veya geçersiz; "
                "CTFd kanalı devre dışı."
            )
        if webhook_url_error is not None:
            logger.warning(
                f"[integrations] Discord webhook URL geçersiz ({webhook_url_error}); "
                "Discord kanalı devre dışı."
            )

        self._log_active_backend()

    def _log_active_backend(self) -> None:
        """Log which notification backend is active at startup."""
        if self._configured_channels():
            logger.info(
                f"[integrations] Entegrasyon aktif, transport: {self.transport}. "
                f"Flag bulunca müjdeyi hemen vereceğim yeğenim!"
            )
        else:
            logger.debug("[integrations] CTFd URL veya webhook yapılandırılmamış — pasif mod.")

    # -------------------------------------------------------------------------
    # Public API
    # -------------------------------------------------------------------------

    @property
    def delivery_results(self) -> tuple[DeliveryResult, ...]:
        """Return immutable, secret-free delivery outcomes collected so far."""
        return tuple(self._delivery_results)

    @property
    def ctfd_url(self) -> str:
        """Return the validated CTFd base URL (empty when disabled)."""
        return self._ctfd_url

    @property
    def suppressed_deliveries(self) -> dict[Channel, int]:
        """Return how many distinct flags each channel skipped for budget."""
        return dict(self._suppressed)

    @property
    def transport(self) -> str:
        """Return the safe, fixed native transport label."""
        return self._transport

    @property
    def configured_channels(self) -> tuple[Channel, ...]:
        """Return configured channel labels without endpoint details."""
        return self._configured_channels()

    def _ctfd_configured(self) -> bool:
        return bool(self.ctfd_url and self.ctfd_token and self.challenge_id > 0)

    def _configured_channels(self) -> tuple[Channel, ...]:
        channels: list[Channel] = []
        if self._ctfd_configured():
            channels.append("ctfd")
        if self.webhook_url:
            channels.append("discord")
        return tuple(channels)

    def notify(self, flag: str, tool_name: str) -> None:
        """
        Queue an immediate fire-and-forget notification for a found flag.

        Returns synchronously. The actual network calls happen in a small
        pool of background workers without blocking the scan.

        Duplicate flags (same string found by multiple tools) are silently
        discarded — each unique flag is dispatched at most once. A channel
        whose per-scan attempt budget is spent skips the flag; the flag still
        reaches the local report.

        Args:
            flag:      The flag string that was found.
            tool_name: Name of the discovering tool (for log context).
        """
        channels = self._configured_channels()
        if not channels:
            return
        if self._closed:
            logger.debug(
                "[integrations] Bildirimler durduruldu; yeni gönderim yok."
            )
            return
        if flag in self._sent_flags:
            logger.debug("[integrations] Çift bildirim gönderimi engellendi.")
            return

        self._sent_flags.add(flag)
        reserved: tuple[Channel, ...] = tuple(
            channel for channel in channels if self._reserve_attempt(channel)
        )
        if not reserved:
            return

        logger.log(
            25,
            f"[integrations] 🚨 Müjde! {tool_name} bir flag buldu. "
            "Yapılandırılmış servislere yolluyorum, dayın hallediyor..."
        )

        self._pending.append((flag, tool_name, reserved))
        if self._live_worker_count() >= MAX_CONCURRENT_REQUESTS_PER_CHANNEL:
            return
        worker = self._run_worker()
        try:
            task = asyncio.create_task(worker)
        except Exception:
            worker.close()
            self._pending.pop()
            self._delivery_results.extend(
                DeliveryResult(channel, False, False, None, "internal")
                for channel in reserved
            )
            logger.warning(
                "[integrations] Bildirim görevi başlatılamadı: internal"
            )
            return
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def cancel_pending(self) -> None:
        """
        Stop notifications for a cancelled scan.

        Queued deliveries are dropped and no new request starts. Requests
        already in flight may finish; drain() waits for them as usual.
        """
        if self._closed:
            return
        self._closed = True
        dropped = self._queued_requests()
        self._pending.clear()
        if dropped:
            logger.warning(
                f"[integrations] Tarama durdu; sırada bekleyen {dropped} "
                "gönderimi yapmıyorum yeğenim."
            )

    async def drain(self, timeout: float = 15.0) -> None:
        """
        Wait for all queued and in-flight notifications to finish.

        Called once at the end of the scan (in a finally block inside runner)
        to ensure Discord/CTFd calls complete before the process exits.
        Respects a timeout so a slow server cannot indefinitely block exit;
        on timeout, or if the wait itself is cancelled, nothing new starts.

        Args:
            timeout: Maximum seconds to wait for pending deliveries.
        """
        try:
            await self._wait_for_workers(timeout)
        except asyncio.CancelledError:
            self._stop_workers()
            raise
        finally:
            self._log_suppression_summary()

    async def _wait_for_workers(self, timeout: float) -> None:
        if not self._live_worker_count():
            self._discard_stranded()
            return

        logger.debug(
            f"[integrations] {len(self._pending)} bekleyen bildirim tamamlanıyor..."
        )
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        try:
            while True:
                live = [task for task in self._tasks if not task.done()]
                if not live:
                    break
                remaining = deadline - loop.time()
                if remaining <= 0:
                    raise asyncio.TimeoutError
                # asyncio.wait never cancels the workers itself, so the
                # timeout path below can count and stop what is still running.
                await asyncio.wait(live, timeout=remaining)
            self._discard_stranded()
            logger.debug("[integrations] Tüm bildirimler tamamlandı.")
        except asyncio.TimeoutError:
            logger.warning(
                f"[integrations] {timeout}s içinde bildirimler bitmedi, devam ediyoruz. "
                "Ağ yavaş olabilir, sorun değil yeğenim."
            )
            self._stop_workers()
            tasks = tuple(self._tasks)
            await asyncio.gather(*tasks, return_exceptions=True)

    def _stop_workers(self) -> None:
        """Close the manager, drop queued work and cancel running workers."""
        self._closed = True
        dropped = self._queued_requests()
        interrupted = self._requests_in_flight
        self._pending.clear()
        for task in tuple(self._tasks):
            task.cancel()
        if dropped or interrupted:
            logger.warning(
                f"[integrations] Bildirimler yarıda kaldı: sıradaki {dropped} "
                f"gönderim yapılmadı, {interrupted} gönderim yarıda kesildi."
            )

    def _discard_stranded(self) -> None:
        # Defensive: queued work can only outlive its workers if a worker
        # task was cancelled from outside. Never send it later.
        if self._pending:
            dropped = self._queued_requests()
            self._pending.clear()
            self._closed = True
            logger.warning(
                f"[integrations] Sıradaki {dropped} gönderim yapılamadan kaldı."
            )

    def _queued_requests(self) -> int:
        return sum(len(channels) for _flag, _tool, channels in self._pending)

    def _live_worker_count(self) -> int:
        # A task is done as soon as its coroutine returns, so this count has
        # no window in which a finished worker still looks alive.
        return sum(1 for task in self._tasks if not task.done())

    async def _run_worker(self) -> None:
        """Deliver queued flags one at a time until the queue is empty."""
        while self._pending and not self._closed:
            flag, tool_name, channels = self._pending.popleft()
            try:
                await self._dispatch(flag, tool_name, channels)
            except asyncio.CancelledError:
                raise
            except Exception:
                self._delivery_results.extend(
                    DeliveryResult(channel, True, False, None, "internal")
                    for channel in channels
                )
                logger.warning("[integrations] Bildirim gönderimi başarısız: internal")

    def _reserve_attempt(self, channel: Channel) -> bool:
        """Take one attempt from the channel budget, or count a suppression."""
        limit = self._attempt_limits[channel]
        if self._attempts_reserved[channel] < limit:
            self._attempts_reserved[channel] += 1
            return True
        self._suppressed[channel] += 1
        if self._suppressed[channel] == 1:
            label = "CTFd" if channel == "ctfd" else "Discord"
            logger.warning(
                f"[integrations] {label} için tarama başına {limit} deneme "
                "sınırına geldik yeğenim; sonraki flag'leri oraya yollamıyorum, "
                "hepsi raporda duruyor."
            )
        return False

    def _log_suppression_summary(self) -> None:
        if self._skipped_after_close:
            logger.warning(
                "[integrations] Durdurulduktan sonra başlamadan bırakılan "
                f"gönderim: {self._skipped_after_close}."
            )
            self._skipped_after_close = 0
        if self._suppressed == self._reported_suppressed:
            return
        self._reported_suppressed = dict(self._suppressed)
        parts = [
            f"{'CTFd' if channel == 'ctfd' else 'Discord'} {count}"
            for channel, count in self._suppressed.items()
            if count
        ]
        logger.warning(
            "[integrations] Gönderim sınırı yüzünden servise gitmeyen flag "
            f"sayısı: {', '.join(parts)}. Hepsi yerel raporda."
        )

    # -------------------------------------------------------------------------
    # Independent channel dispatch
    # -------------------------------------------------------------------------

    async def _dispatch(
        self,
        flag: str,
        tool_name: str,
        channels: tuple[Channel, ...] | None = None,
    ) -> tuple[DeliveryResult, ...]:
        """Deliver the given (default: configured) channels independently."""
        del tool_name
        selected = self._configured_channels() if channels is None else channels
        entered = [0]
        deliveries = []
        if "ctfd" in selected and self._ctfd_configured():
            deliveries.append(self._deliver_and_record("ctfd", flag, entered))
        if "discord" in selected and self.webhook_url:
            deliveries.append(self._deliver_and_record("discord", flag, entered))
        if not deliveries:
            return ()

        try:
            results = await asyncio.gather(*deliveries)
        except asyncio.CancelledError:
            # Requests cancelled before their first step never reached the
            # gate below; count them with the other unsent requests.
            self._skipped_after_close += len(deliveries) - entered[0]
            raise
        return tuple(result for result in results if result is not None)

    async def _deliver_and_record(
        self, channel: Channel, flag: str, entered: list[int] | None = None
    ) -> DeliveryResult | None:
        """Gate, send and record one channel request on its own.

        The closed check sits right before the transport with no await in
        between, so nothing starts after cancel_pending() or a drain stop,
        even if gather() had already scheduled this request. Each result is
        recorded when its own channel finishes.
        """
        if entered is not None:
            entered[0] += 1
        if self._closed:
            self._skipped_after_close += 1
            return None
        self._requests_in_flight += 1
        try:
            result = await self._deliver(channel, flag)
        finally:
            self._requests_in_flight -= 1
        self._delivery_results.append(result)
        self._log_delivery_result(result)
        return result

    async def _deliver(self, channel: Channel, flag: str) -> DeliveryResult:
        """Attempt one channel and convert ordinary failures to safe results."""
        try:
            if self._transport == "aiohttp":
                if channel == "ctfd":
                    return await self._send_ctfd_aiohttp(flag)
                return await self._send_discord_aiohttp(flag)
            if channel == "ctfd":
                return await self._send_ctfd_urllib(flag)
            return await self._send_discord_urllib(flag)
        except (asyncio.TimeoutError, TimeoutError):
            return DeliveryResult(channel, True, False, None, "timeout")
        except urllib.error.URLError as exc:
            category: ErrorCategory = (
                "timeout" if isinstance(exc.reason, TimeoutError) else "network"
            )
            return DeliveryResult(channel, True, False, None, category)
        except OSError:
            return DeliveryResult(channel, True, False, None, "network")
        except Exception as exc:
            client_error = (
                getattr(self._aiohttp, "ClientError", None)
                if self._aiohttp is not None
                else None
            )
            if isinstance(client_error, type) and isinstance(exc, client_error):
                return DeliveryResult(channel, True, False, None, "network")
            return DeliveryResult(channel, True, False, None, "internal")

    @staticmethod
    def _log_delivery_result(result: DeliveryResult) -> None:
        label = "CTFd" if result.channel == "ctfd" else "Discord"
        if result.success:
            logger.info(f"[integrations] {label} bildirimi gönderildi.")
        elif result.error_category == "rejected" and result.status_code is not None:
            logger.warning(
                f"[integrations] {label} bildirimi HTTP {result.status_code} ile reddedildi."
            )
        else:
            logger.warning(
                f"[integrations] {label} bildirimi başarısız: "
                f"{result.error_category or 'internal'}"
            )

    def _ctfd_payload(self, flag: str) -> dict[str, object]:
        return {"challenge_id": self.challenge_id, "submission": flag}

    def _discord_payload(self, flag: str) -> dict[str, object]:
        embed = {
            "title": "🚩 Dayı Flag Buldu!",
            "color": 0xFEE75C,
            "fields": [
                {
                    "name": "Challenge",
                    "value": f"`{self.challenge_name}`",
                    "inline": True,
                },
                {
                    "name": "Flag",
                    "value": f"||`{flag}`||",
                    "inline": False,
                },
            ],
            "footer": {
                "text": f"Dayı Stego Solver v{__version__} — Hallederiz yeğenim!"
            },
        }
        return {"embeds": [embed]}

    async def _send_ctfd_aiohttp(self, flag: str) -> DeliveryResult:
        if self._aiohttp is None:
            raise RuntimeError("aiohttp transport unavailable")
        timeout = self._aiohttp.ClientTimeout(
            total=NOTIFICATION_TOTAL_TIMEOUT,
            connect=NOTIFICATION_CONNECT_TIMEOUT,
            sock_read=NOTIFICATION_READ_TIMEOUT,
        )
        headers = {
            "Authorization": f"Token {self.ctfd_token}",
            "Content-Type": "application/json",
        }
        url = f"{self.ctfd_url}/api/v1/challenges/attempt"
        async with self._aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(
                url,
                json=self._ctfd_payload(flag),
                headers=headers,
                allow_redirects=False,
            ) as response:
                status_code = response.status
                if not 200 <= status_code < 300:
                    return DeliveryResult("ctfd", True, False, status_code, "rejected")
                body, oversized = await _read_aiohttp_body_bounded(response)
                return _ctfd_delivery_result(status_code, body, oversized)

    async def _send_discord_aiohttp(self, flag: str) -> DeliveryResult:
        if self._aiohttp is None:
            raise RuntimeError("aiohttp transport unavailable")
        timeout = self._aiohttp.ClientTimeout(
            total=NOTIFICATION_TOTAL_TIMEOUT,
            connect=NOTIFICATION_CONNECT_TIMEOUT,
            sock_read=NOTIFICATION_READ_TIMEOUT,
        )
        async with self._aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(
                self.webhook_url,
                json=self._discord_payload(flag),
                allow_redirects=False,
            ) as response:
                if response.status == 204:
                    return DeliveryResult("discord", True, True, 204, None)
                return DeliveryResult(
                    "discord", True, False, response.status, "rejected"
                )

    async def _send_ctfd_urllib(self, flag: str) -> DeliveryResult:
        headers = {"Authorization": f"Token {self.ctfd_token}"}
        url = f"{self.ctfd_url}/api/v1/challenges/attempt"
        response = await _run_urllib_post_isolated(
            url,
            self._ctfd_payload(flag),
            headers,
            True,
            timeout=NOTIFICATION_TOTAL_TIMEOUT,
        )
        return _ctfd_delivery_result(
            response.status_code,
            response.body,
            response.body_oversized,
        )

    async def _send_discord_urllib(self, flag: str) -> DeliveryResult:
        response = await _run_urllib_post_isolated(
            self.webhook_url,
            self._discord_payload(flag),
            None,
            False,
            timeout=NOTIFICATION_TOTAL_TIMEOUT,
        )
        if response.status_code == 204:
            return DeliveryResult("discord", True, True, 204, None)
        return DeliveryResult(
            "discord", True, False, response.status_code, "rejected"
        )


# ---------------------------------------------------------------------------
# Factory — used by cli.py to construct the integration from parsed args.
# ---------------------------------------------------------------------------

def build_integration(
    webhook_url: str | None = None,
    ctfd_url: str | None = None,
    ctfd_token: str | None = None,
    challenge_id: int | None = None,
    challenge_name: str | None = None,
    ctfd_allow_http: bool = False,
) -> Optional["IntegrationManager"]:
    """
    Select CLI/environment values and construct a manager for valid channels.

    Returns None when neither CTFd nor Discord is completely and validly
    configured, keeping the default behavior identical to v1.x.

    Args:
        webhook_url:    Discord incoming webhook URL.
        ctfd_url:       CTFd platform base URL.
        ctfd_token:     CTFd API token.
        challenge_id:   CTFd challenge ID (0 = no submission).
        challenge_name: Human-readable challenge name (Discord embed label).
        ctfd_allow_http: Explicit opt-in to plain HTTP for a non-loopback CTFd.

    Returns:
        Configured IntegrationManager instance, or None.
    """
    configuration = select_notification_configuration(
        webhook_url=webhook_url,
        ctfd_url=ctfd_url,
        ctfd_token=ctfd_token,
        challenge_id=challenge_id,
        challenge_name=challenge_name,
    )
    if not (
        configuration.webhook_url
        or configuration.ctfd_url
        or configuration.ctfd_token
        or configuration.challenge_id
    ):
        return None

    manager = IntegrationManager(
        webhook_url=configuration.webhook_url,
        ctfd_url=configuration.ctfd_url,
        ctfd_token=configuration.ctfd_token,
        challenge_id=configuration.challenge_id,
        challenge_name=configuration.challenge_name,
        ctfd_allow_http=ctfd_allow_http,
    )
    if not manager.configured_channels:
        return None
    return manager
