"""CTFd transport policy: HTTPS by default, loopback HTTP, explicit opt-in (T3.4).

Only local loopback servers and fake transports are used; no public endpoint
or real credential is contacted.
"""

import asyncio
import http.server
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from dayi import cli
from dayi.integrations import (
    IntegrationManager,
    _netloc_matches_hostname,
    _normalize_notification_url,
    _resolve_aiohttp,
    build_integration,
    inspect_native_notification_configuration,
    is_loopback_host,
)

_TOKEN = "ctfd-secret-token"
_NOTIFICATION_ENV_PREFIXES = ("DAYI_CTFD_", "DAYI_DISCORD_", "DAYI_CHALLENGE_")


def _clean_environment() -> dict[str, str]:
    return {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(_NOTIFICATION_ENV_PREFIXES)
        and key.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")
    }


def _manager(**kwargs) -> IntegrationManager:
    with patch("dayi.integrations._resolve_aiohttp", return_value=None):
        return IntegrationManager(**kwargs)


LOOPBACK_HTTP = (
    "http://localhost",
    "http://LOCALHOST:8000",
    "http://127.0.0.1",
    "http://127.5.6.7:8080/ctfd",
    "http://[::1]:8000",
    "HTTP://127.0.0.1/Base/",
)

REMOTE_HTTP = (
    "http://ctfd.example",
    "http://ctfd.example:8000/base",
    "http://localhost.ctfd.example",
    "http://ctfd.localhost",
    "http://127.0.0.1.nip.io",
    "http://evil-127.0.0.1.example",
    "http://localhost.",
    "http://127.0.0.1.",
    "http://127.1",
    "http://0x7f000001",
    "http://2130706433",
    "http://0.0.0.0",
    "http://10.0.0.1",
    "http://[::]",
    "http://[::ffff:127.0.0.1]",
    "http://[fe80::1%25lo]",
    "http://[::1%25lo]",
)

ALWAYS_REJECTED = (
    "ftp://ctfd.example",
    "file:///etc/passwd",
    "javascript:alert(1)",
    "https://",
    "http:/ctfd.example",
    "http://user:password@127.0.0.1",
    "http://token@ctfd.example",
    "https://user@ctfd.example",
    "http://127.0.0.1/path?token=x",
    "http://127.0.0.1/#frag",
    "http://127.0.0.1 /",
    "http://[::1",
    "http://127.0.0.1:99999",
    "http://１２７.０.０.１",
)


class LoopbackRecognitionTests(unittest.TestCase):
    def test_only_literal_loopback_destinations_are_recognized(self) -> None:
        for host in ("localhost", "LocalHost", "127.0.0.1", "127.255.0.9", "::1"):
            with self.subTest(host=host):
                self.assertTrue(is_loopback_host(host))
        for host in (
            None, "", "localhost.", "ctfd.localhost", "localhost.example",
            "127.0.0.1.example", "127.1", "0x7f000001", "2130706433",
            "0177.0.0.1", "0.0.0.0", "::", "::ffff:127.0.0.1", "::1%lo",
            "fe80::1%lo", "１２７.０.０.１", "127.0.0.1 ",
        ):
            with self.subTest(host=host):
                self.assertFalse(is_loopback_host(host))

    def test_classification_never_resolves_names(self) -> None:
        with patch.object(socket, "getaddrinfo", side_effect=AssertionError), patch.object(
            socket, "gethostbyname", side_effect=AssertionError
        ):
            self.assertTrue(is_loopback_host("localhost"))
            self.assertFalse(is_loopback_host("ctfd.example"))


class UrlPolicyTests(unittest.TestCase):
    def test_https_is_accepted_by_default(self) -> None:
        for value, expected in (
            ("https://ctfd.example", "https://ctfd.example"),
            ("HTTPS://ctfd.example/base///", "https://ctfd.example/base"),
            ("https://ctfd.example:8443", "https://ctfd.example:8443"),
            ("https://[2001:db8::1]:8443", "https://[2001:db8::1]:8443"),
            ("https://[fe80::1%25ETH0]:8443", "https://[fe80::1%25ETH0]:8443"),
            ("https://CTFd.Example/", "https://CTFd.Example"),
        ):
            with self.subTest(value=value):
                self.assertEqual(_normalize_notification_url(value, "ctfd"), (expected, None))

    def test_loopback_http_is_accepted_without_opt_in(self) -> None:
        for value in LOOPBACK_HTTP:
            with self.subTest(value=value):
                normalized, reason = _normalize_notification_url(value, "ctfd")
                self.assertIsNone(reason)
                self.assertTrue(normalized.startswith("http://"))

    def test_remote_http_requires_explicit_opt_in(self) -> None:
        for value in REMOTE_HTTP:
            with self.subTest(value=value):
                normalized, reason = _normalize_notification_url(value, "ctfd")
                self.assertEqual(normalized, "")
                self.assertIsNotNone(reason)
                assert reason is not None
                self.assertIn("--ctfd-allow-http", reason)
                opted, opted_reason = _normalize_notification_url(
                    value, "ctfd", allow_http=True
                )
                self.assertIsNone(opted_reason)
                self.assertTrue(opted.startswith("http://"))

    def test_malformed_and_unsafe_urls_are_rejected_even_with_opt_in(self) -> None:
        for value in ALWAYS_REJECTED:
            for allow_http in (False, True):
                with self.subTest(value=value, allow_http=allow_http):
                    normalized, reason = _normalize_notification_url(
                        value, "ctfd", allow_http=allow_http
                    )
                    self.assertEqual(normalized, "")
                    self.assertIsNotNone(reason)

    def test_written_host_must_equal_the_parsed_host(self) -> None:
        # Older CPython patch releases (before the CVE-2024-11168 fix) parse
        # these netlocs with hostname "::1"; build the parse results directly
        # so the guard is exercised on every interpreter.
        import urllib.parse

        for netloc in (
            "evil.example[::1]:8000",
            "evil.example[::1]",
            "[::1]evil.example",
            "[::1]]",
            "[::1",
        ):
            with self.subTest(netloc=netloc):
                parsed = urllib.parse.SplitResult("http", netloc, "", "", "")
                self.assertFalse(_netloc_matches_hostname(parsed))
        for netloc in ("[::1]:8000", "[::1]", "LOCALHOST:80", "127.0.0.1", "ctfd.example:8443"):
            with self.subTest(netloc=netloc):
                parsed = urllib.parse.SplitResult("http", netloc, "", "", "")
                self.assertTrue(_netloc_matches_hostname(parsed))

    def test_bracket_ambiguity_is_rejected_even_by_a_lenient_parser(self) -> None:
        import urllib.parse

        if not hasattr(urllib.parse, "_check_bracketed_netloc"):
            self.skipTest("this interpreter has no bracketed-netloc check to disable")
        with patch.object(urllib.parse, "_check_bracketed_netloc", lambda netloc: None):
            for allow_http in (False, True):
                with self.subTest(allow_http=allow_http):
                    normalized, reason = _normalize_notification_url(
                        "http://evil.example[::1]:8000", "ctfd", allow_http=allow_http
                    )
                    self.assertEqual(normalized, "")
                    self.assertIsNotNone(reason)

    def test_discord_policy_is_unchanged_by_the_ctfd_opt_in(self) -> None:
        for value in ("http://localhost/hook", "http://discord.example/hook"):
            with self.subTest(value=value):
                normalized, reason = _normalize_notification_url(
                    value, "discord", allow_http=True
                )
                self.assertEqual(normalized, "")
                self.assertIsNotNone(reason)


class EntryPointTests(unittest.TestCase):
    def test_cli_option_is_off_by_default_and_explicit(self) -> None:
        default = cli.parse_cli_args(["scan", "target.bin"])
        self.assertFalse(default.ctfd_allow_http)
        explicit = cli.parse_cli_args(["scan", "target.bin", "--ctfd-allow-http"])
        self.assertTrue(explicit.ctfd_allow_http)

    def test_cli_and_environment_urls_follow_the_same_policy(self) -> None:
        for source in ("cli", "environment"):
            for allow_http, expected in ((False, None), (True, ("ctfd",))):
                with self.subTest(source=source, allow_http=allow_http):
                    environment = _clean_environment()
                    environment["DAYI_CTFD_TOKEN"] = _TOKEN
                    environment["DAYI_CTFD_CHALLENGE_ID"] = "7"
                    url = None
                    if source == "environment":
                        environment["DAYI_CTFD_URL"] = "http://ctfd.example"
                    else:
                        url = "http://ctfd.example"
                    with patch.dict(os.environ, environment, clear=True), patch(
                        "dayi.integrations._resolve_aiohttp", return_value=None
                    ):
                        manager = build_integration(
                            ctfd_url=url, ctfd_allow_http=allow_http
                        )
                    channels = None if manager is None else manager.configured_channels
                    self.assertEqual(channels, expected)

    def test_parsed_cli_arguments_reach_the_manager(self) -> None:
        environment = _clean_environment()
        for argv, expected in (
            ([], ()),
            (["--ctfd-allow-http"], ("ctfd",)),
        ):
            with self.subTest(argv=argv):
                args = cli.parse_cli_args([
                    "scan", "target.bin", "--ctfd-url", "http://ctfd.example",
                    "--ctfd-token", _TOKEN, "--challenge-id", "7",
                    "--webhook", "https://discord.example/hook", *argv,
                ])
                with patch.dict(os.environ, environment, clear=True), patch(
                    "dayi.integrations._resolve_aiohttp", return_value=None
                ):
                    manager = build_integration(
                        webhook_url=args.webhook,
                        ctfd_url=args.ctfd_url,
                        ctfd_token=args.ctfd_token,
                        challenge_id=args.challenge_id,
                        challenge_name=args.challenge_name,
                        ctfd_allow_http=args.ctfd_allow_http,
                    )
                assert manager is not None
                self.assertEqual(
                    tuple(c for c in manager.configured_channels if c == "ctfd"), expected
                )

    def test_direct_construction_defaults_to_the_secure_policy(self) -> None:
        manager = _manager(ctfd_url="http://ctfd.example", ctfd_token=_TOKEN, challenge_id=7)
        self.assertEqual(manager.configured_channels, ())
        opted = _manager(
            ctfd_url="http://ctfd.example", ctfd_token=_TOKEN, challenge_id=7,
            ctfd_allow_http=True,
        )
        self.assertEqual(opted.configured_channels, ("ctfd",))
        loopback = _manager(ctfd_url="http://127.0.0.1:8000", ctfd_token=_TOKEN, challenge_id=7)
        self.assertEqual(loopback.configured_channels, ("ctfd",))

    def test_validated_url_cannot_be_replaced_later(self) -> None:
        manager = _manager(ctfd_url="https://ctfd.example", ctfd_token=_TOKEN, challenge_id=7)
        with self.assertRaises(AttributeError):
            manager.ctfd_url = "http://ctfd.example"  # type: ignore[misc]
        self.assertEqual(manager.ctfd_url, "https://ctfd.example")

    def test_doctor_reports_remote_http_as_invalid(self) -> None:
        base = {"DAYI_CTFD_TOKEN": _TOKEN, "DAYI_CTFD_CHALLENGE_ID": "7"}
        for url, status in (
            ("http://ctfd.example", "invalid"),
            ("http://127.0.0.1:8000", "configured"),
            ("https://ctfd.example", "configured"),
        ):
            with self.subTest(url=url), patch(
                "dayi.integrations._resolve_aiohttp", return_value=None
            ):
                result = inspect_native_notification_configuration(
                    {**base, "DAYI_CTFD_URL": url}
                )
            self.assertEqual(result.ctfd_status, status)


class CliWiringTests(unittest.IsolatedAsyncioTestCase):
    async def test_scan_passes_the_opt_in_to_the_builder(self) -> None:
        from unittest.mock import Mock

        from dayi.reporter import ScanReport

        for argv, expected in (([], False), (["--ctfd-allow-http"], True)):
            with self.subTest(argv=argv), tempfile.TemporaryDirectory() as directory:
                target = Path(directory) / "target.bin"
                target.write_bytes(b"nothing")
                args = cli.parse_cli_args(["scan", str(target), *argv])

                class FakeRunner:
                    def __init__(self, **kwargs):
                        pass

                    async def run_all(self):
                        return ScanReport(
                            target_file=str(target),
                            flag_pattern="FLAG",
                            wordlist=None,
                            started_at="start",
                            finished_at="finish",
                            all_flags=[],
                            tool_results=[],
                        )

                with patch("dayi.cli.build_integration", return_value=None) as builder, patch(
                    "dayi.cli.DayiRunner", FakeRunner
                ):
                    await cli._run_analysis(args, Mock())
                self.assertIs(builder.call_args.kwargs["ctfd_allow_http"], expected)


class DiagnosticsTests(unittest.TestCase):
    def test_rejection_is_reported_without_url_or_token(self) -> None:
        with self.assertLogs("dayi", level="WARNING") as captured:
            manager = _manager(
                ctfd_url="http://ctfd-secret-host.example/secret-path",
                ctfd_token=_TOKEN,
                challenge_id=7,
            )
        self.assertEqual(manager.configured_channels, ())
        rendered = "\n".join(captured.output)
        self.assertIn("--ctfd-allow-http", rendered)
        for secret in (_TOKEN, "ctfd-secret-host", "secret-path"):
            self.assertNotIn(secret, rendered)

    def test_opt_in_is_never_silent(self) -> None:
        with self.assertLogs("dayi", level="WARNING") as captured:
            _manager(
                ctfd_url="http://ctfd-secret-host.example/secret-path",
                ctfd_token=_TOKEN,
                challenge_id=7,
                ctfd_allow_http=True,
            )
        rendered = "\n".join(captured.output)
        self.assertIn("HTTP", rendered)
        for secret in (_TOKEN, "ctfd-secret-host", "secret-path"):
            self.assertNotIn(secret, rendered)

    def test_opt_in_warning_only_when_ctfd_is_active(self) -> None:
        with self.assertLogs("dayi", level="INFO") as captured:
            _manager(ctfd_url="http://ctfd.example", ctfd_allow_http=True)
        rendered = "\n".join(captured.output)
        self.assertIn("eksik veya geçersiz", rendered)
        self.assertNotIn("--ctfd-allow-http açık", rendered)

    def test_rejected_url_with_embedded_credentials_is_not_echoed(self) -> None:
        with self.assertLogs("dayi", level="WARNING") as captured:
            _manager(
                ctfd_url="http://admin:hunter2@ctfd.example",
                ctfd_token=_TOKEN,
                challenge_id=7,
                ctfd_allow_http=True,
            )
        rendered = "\n".join(captured.output)
        for secret in ("admin", "hunter2", _TOKEN):
            self.assertNotIn(secret, rendered)


class NoRequestTests(unittest.IsolatedAsyncioTestCase):
    async def test_rejected_ctfd_configuration_sends_nothing_to_ctfd(self) -> None:
        calls: list[str] = []

        async def endpoint(url, *args, **kwargs):
            calls.append(url)
            from dayi.integrations import _HttpResponse

            return _HttpResponse(204, None, False)

        manager = _manager(
            ctfd_url="http://ctfd.example",
            ctfd_token=_TOKEN,
            challenge_id=7,
            webhook_url="https://discord.example/hook",
        )
        with patch("dayi.integrations._run_urllib_post_isolated", endpoint):
            for index in range(3):
                manager.notify(f"CTF{{f{index}}}", "tool")
            await manager.drain()

        self.assertEqual(manager.configured_channels, ("discord",))
        self.assertEqual(calls, ["https://discord.example/hook"] * 3)

    async def test_budgets_are_unchanged_for_accepted_transports(self) -> None:
        calls: list[str] = []

        async def endpoint(url, *args, **kwargs):
            calls.append(url)
            from dayi.integrations import _HttpResponse

            return _HttpResponse(200, b'{"data": {"status": "incorrect"}}', False)

        for url in ("https://ctfd.example", "http://127.0.0.1:8000"):
            with self.subTest(url=url):
                calls.clear()
                manager = _manager(ctfd_url=url, ctfd_token=_TOKEN, challenge_id=7)
                with patch("dayi.integrations._run_urllib_post_isolated", endpoint):
                    for index in range(30):
                        manager.notify(f"CTF{{f{index}}}", "tool")
                    await manager.drain()
                self.assertEqual(len(calls), 5)


class _RecordingHandler(http.server.BaseHTTPRequestHandler):
    status = 200
    location: str | None = None
    body = b'{"data": {"status": "correct"}}'

    def do_POST(self):  # noqa: N802 - http.server API
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        self.server.requests.append(  # type: ignore[attr-defined]
            (self.path, self.headers.get("Authorization"))
        )
        self.send_response(self.status)
        if self.location:
            self.send_header("Location", self.location)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, format, *args):  # noqa: A002 - http.server API
        del format, args


class _LocalServer:
    def __init__(self, handler_attrs: dict | None = None, tls_context=None) -> None:
        handler = type("Handler", (_RecordingHandler,), dict(handler_attrs or {}))
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.server.requests = []  # type: ignore[attr-defined]
        self.handshake_errors = 0
        if tls_context is not None:
            self.server.socket = tls_context.wrap_socket(
                self.server.socket, server_side=True, do_handshake_on_connect=False
            )
            original = self.server.finish_request

            def finish(request, client_address):
                try:
                    request.do_handshake()
                except (ssl.SSLError, OSError):
                    self.handshake_errors += 1
                    return
                original(request, client_address)

            self.server.finish_request = finish  # type: ignore[method-assign]
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def requests(self) -> list:
        return self.server.requests  # type: ignore[attr-defined]

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        return False


def _self_signed_context(directory: Path) -> ssl.SSLContext:
    cert, key = directory / "cert.pem", directory / "key.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-days", "1",
            "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
        timeout=60,
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    return context


class LocalServerTransportTests(unittest.IsolatedAsyncioTestCase):
    """Real urllib transport (isolated worker) against loopback test servers."""

    async def test_loopback_http_reaches_the_local_server_directly(self) -> None:
        with _LocalServer() as target, _LocalServer() as proxy:
            environment = _clean_environment()
            environment["HTTP_PROXY"] = f"http://127.0.0.1:{proxy.port}"
            environment["http_proxy"] = environment["HTTP_PROXY"]
            with patch.dict(os.environ, environment, clear=True):
                manager = _manager(
                    ctfd_url=f"http://127.0.0.1:{target.port}",
                    ctfd_token=_TOKEN,
                    challenge_id=7,
                )
                result = await manager._deliver("ctfd", "CTF{local}")

        self.assertTrue(result.success)
        self.assertEqual(target.requests, [("/api/v1/challenges/attempt", f"Token {_TOKEN}")])
        # Loopback is contacted directly, never through a configured proxy.
        self.assertEqual(proxy.requests, [])

    async def test_remote_http_opt_in_still_uses_the_environment_proxy(self) -> None:
        # Only loopback bypasses proxies. The fake proxy answers for a remote
        # name, so nothing leaves the machine.
        with _LocalServer() as proxy:
            environment = _clean_environment()
            environment["HTTP_PROXY"] = f"http://127.0.0.1:{proxy.port}"
            environment["http_proxy"] = environment["HTTP_PROXY"]
            with patch.dict(os.environ, environment, clear=True):
                manager = _manager(
                    ctfd_url="http://ctfd.invalid",
                    ctfd_token=_TOKEN,
                    challenge_id=7,
                    ctfd_allow_http=True,
                )
                result = await manager._deliver("ctfd", "CTF{proxy}")

        self.assertTrue(result.success)
        self.assertEqual(
            proxy.requests,
            [("http://ctfd.invalid/api/v1/challenges/attempt", f"Token {_TOKEN}")],
        )

    async def test_redirects_are_not_followed(self) -> None:
        with _LocalServer() as other:
            location = f"http://127.0.0.1:{other.port}/api/v1/challenges/attempt"
            attrs = {"status": 302, "location": location}
            with _LocalServer(attrs) as target:
                manager = _manager(
                    ctfd_url=f"http://127.0.0.1:{target.port}",
                    ctfd_token=_TOKEN,
                    challenge_id=7,
                )
                result = await manager._deliver("ctfd", "CTF{redirect}")

        self.assertFalse(result.success)
        self.assertEqual(result.status_code, 302)
        self.assertEqual(len(target.requests), 1)
        self.assertEqual(other.requests, [])

    @unittest.skipUnless(shutil.which("openssl"), "openssl CLI is needed for a test certificate")
    async def test_untrusted_certificate_is_rejected_even_with_the_opt_in(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            context = _self_signed_context(Path(directory))
            with _LocalServer(tls_context=context) as server:
                for allow_http in (False, True):
                    with self.subTest(allow_http=allow_http):
                        manager = _manager(
                            ctfd_url=f"https://127.0.0.1:{server.port}",
                            ctfd_token=_TOKEN,
                            challenge_id=7,
                            ctfd_allow_http=allow_http,
                        )
                        result = await manager._deliver("ctfd", "CTF{tls}")
                        self.assertFalse(result.success)
                        self.assertIn(result.error_category, ("network", "internal"))

        # The handshake failed before any HTTP request (and token) was sent.
        self.assertEqual(server.requests, [])
        self.assertGreaterEqual(server.handshake_errors, 2)

    @unittest.skipUnless(shutil.which("openssl"), "openssl CLI is needed for a test certificate")
    async def test_untrusted_certificate_is_rejected_by_aiohttp(self) -> None:
        aiohttp = _resolve_aiohttp()
        if aiohttp is None:
            self.skipTest("aiohttp is not installed")
        with tempfile.TemporaryDirectory() as directory:
            context = _self_signed_context(Path(directory))
            with _LocalServer(tls_context=context) as server:
                with patch("dayi.integrations._resolve_aiohttp", return_value=aiohttp):
                    manager = IntegrationManager(
                        ctfd_url=f"https://127.0.0.1:{server.port}",
                        ctfd_token=_TOKEN,
                        challenge_id=7,
                        ctfd_allow_http=True,
                    )
                self.assertEqual(manager.transport, "aiohttp")
                result = await asyncio.wait_for(
                    manager._deliver("ctfd", "CTF{tls}"), timeout=30
                )

        self.assertFalse(result.success)
        self.assertEqual(server.requests, [])


class AiohttpRequestOptionsTests(unittest.IsolatedAsyncioTestCase):
    async def test_aiohttp_requests_keep_default_tls_and_no_redirects(self) -> None:
        sessions: list[dict] = []
        posts: list[dict] = []

        class Response:
            status = 400

            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

        class Session:
            def __init__(self, **kwargs):
                sessions.append(kwargs)

            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

            def post(self, url, **kwargs):
                posts.append(kwargs)
                return Response()

        class FakeAiohttp:
            ClientSession = Session

            @staticmethod
            def ClientTimeout(**kwargs):  # noqa: N802 - aiohttp API
                return kwargs

        with patch("dayi.integrations._resolve_aiohttp", return_value=FakeAiohttp()):
            manager = IntegrationManager(
                ctfd_url="http://ctfd.example",
                ctfd_token=_TOKEN,
                challenge_id=7,
                ctfd_allow_http=True,
            )
        await manager._deliver("ctfd", "CTF{x}")

        self.assertEqual(len(posts), 1)
        self.assertIs(posts[0]["allow_redirects"], False)
        self.assertNotIn("ssl", posts[0])
        self.assertNotIn("verify_ssl", posts[0])
        self.assertNotIn("trust_env", sessions[0])
        self.assertNotIn("connector", sessions[0])


if __name__ == "__main__":
    unittest.main()
