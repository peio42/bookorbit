"""Exercise the embedded probe against loopback and verify its retry and diagnostic policy."""
import contextlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

import smoke


class Fixture(BaseHTTPRequestHandler):
    replies = {
        "/ok": (200, b'{"status":"ok"}'),
        "/empty": (204, b""),
        "/unauthorized": (401, b'{"error":"unauthorized"}'),
        "/starting": (503, b'{"status":"error"}'),
        "/malformed": (200, b'{"status":'),
        "/malformed-unavailable": (503, b'not a health response'),
    }

    def do_GET(self):
        status, body = self.replies[self.path]
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class StoryGuidePollTest(unittest.TestCase):
    def test_waits_for_queued_and_running_jobs_before_accepting_a_guide(self):
        guide = {"format": 1}
        responses = [
            {"guide": None, "job": {"kind": "build", "state": "queued"}},
            {"guide": None, "job": {"kind": "build", "state": "running", "phase": "names"}},
            {"guide": guide, "job": None},
        ]
        with patch.object(smoke.time, "sleep"), patch.object(smoke, "guide_progress", wraps=smoke.guide_progress) as progress:
            samples = iter(responses)
            self.assertEqual(smoke.wait(lambda: smoke.guide_progress(next(samples)), "guide"), guide)
            self.assertEqual(progress.call_count, len(responses))

    def test_stops_on_paused_and_failed_jobs_without_exposing_provider_details(self):
        for state in ("paused", "failed"):
            with self.subTest(state=state):
                response = {"guide": None, "job": {"state": state, "reason": "credential-canary"}}
                with self.assertRaisesRegex(smoke.SmokeError, f"^Scripted build ended in {state}$"):
                    smoke.guide_progress(response)

    def test_rejects_malformed_story_guide_responses(self):
        for response in (
            [],
            {"job": None},
            {"guide": None},
            {"guide": None, "job": {"status": "running"}},
            {"guide": None, "job": {"state": "credential-canary"}},
            {"guide": None, "job": []},
            {"guide": {"format": 2}, "job": None},
        ):
            with self.subTest(response=response):
                with self.assertRaisesRegex(smoke.SmokeError, "^Invalid Story Guide"):
                    smoke.guide_progress(response)

    def test_empty_status_can_wait(self):
        self.assertIsNone(smoke.guide_progress({"guide": None, "job": None}))


class SmokeHttpTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), Fixture)
        cls.thread = threading.Thread(target=cls.server.serve_forever)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join()
        cls.server.server_close()

    def setUp(self):
        self.stack = smoke.Stack(Path("unused"), "unused")

    def invoke(self, *args, data, check):
        method, url, fields, body = json.loads(data)
        path = url.split(":3000", 1)[1]
        url = f"http://127.0.0.1:{self.port}{path}"
        env = {**os.environ, "http_proxy": "http://127.0.0.1:1", "no_proxy": "", "NO_PROXY": ""}
        return subprocess.run((sys.executable, "-c", args[-1]), env=env, input=json.dumps([method, url, fields, body]),
                              text=True, capture_output=True, check=False, timeout=5)

    def request(self, path, **kwargs):
        self.port = self.server.server_port
        with patch.object(smoke, "docker", side_effect=self.invoke):
            return self.stack.request(path, **kwargs)

    def test_json_response_bypasses_proxy(self):
        self.assertEqual(self.request("/ok"), {"status": "ok"})
        self.assertEqual(self.stack.last_http_probe, {"outcome": "http-response", "status": 200})

    def test_empty_http_response(self):
        self.assertEqual(self.request("/empty", expected=204), {})
        self.assertEqual(self.request("/empty", expected=204, raw=True), b"")

    def test_http_error_is_available_and_unauthorized_does_not_retry(self):
        self.assertEqual(self.request("/unauthorized", expected=401), {"error": "unauthorized"})
        with self.assertRaisesRegex(smoke.SmokeError, "401"):
            self.request("/unauthorized", startup=True)
        self.assertEqual(self.stack.last_http_probe["status"], 401)

    def test_startup_503_retries(self):
        self.assertIsNone(self.request("/starting", startup=True))
        self.assertEqual(self.stack.last_http_probe["status"], 503)
        with self.assertRaisesRegex(smoke.SmokeError, "503"):
            self.request("/starting")

    def test_connection_refused_only_retries_during_startup(self):
        with socket.socket() as unlistened:
            unlistened.bind(("127.0.0.1", 0))
            self.port = unlistened.getsockname()[1]
            with patch.object(smoke, "docker", side_effect=self.invoke):
                self.assertIsNone(self.stack.request("/ok", startup=True))
                self.assertEqual(self.stack.last_http_probe, {"outcome": "connection-refused"})
                with self.assertRaisesRegex(smoke.SmokeError, "connection-refused"):
                    self.stack.request("/ok")

    def test_unexpected_helper_exception_fails_without_exposing_stderr(self):
        self.port = self.server.server_port

        def fail(*args, **kwargs):
            return self.invoke(*args[:-1], 'raise TypeError("setup-token-canary")', **kwargs)

        with patch.object(smoke, "docker", side_effect=fail) as docker:
            with self.assertRaisesRegex(smoke.SmokeError, "^HTTP helper execution failed$"):
                self.stack.request("/ok", startup=True)
            docker.assert_called_once()
        self.assertEqual(self.stack.last_http_probe,
                         {"outcome": "helper-execution-failed", "exit_code": 1, "exception_type": "TypeError"})

    def test_malformed_http_payload_fails_during_startup(self):
        for path, status in (("/malformed", 200), ("/malformed-unavailable", 503)):
            with self.subTest(path=path):
                with self.assertRaisesRegex(smoke.SmokeError, "malformed JSON"):
                    self.request(path, startup=True)
                self.assertEqual(self.stack.last_http_probe, {"outcome": "malformed-json", "status": status})

    def test_invalid_helper_output_fails_during_startup(self):
        for stdout in ("not JSON", '{"status": 200, "body": "%%"}', '{"transport":"unknown"}'):
            with self.subTest(stdout=stdout):
                with patch.object(smoke, "docker", return_value=subprocess.CompletedProcess([], 0, stdout, "")):
                    with self.assertRaisesRegex(smoke.SmokeError, "malformed response"):
                        self.stack.request("/ok", startup=True)

    def test_healthy_response_must_report_ok(self):
        with patch.object(self.stack, "require_running"), patch.object(self.stack, "request", return_value={}):
            with self.assertRaisesRegex(smoke.SmokeError, "invalid health payload"):
                self.stack.application_ready()

    def test_exited_application_fails_before_making_a_probe(self):
        with patch.object(self.stack, "container_state", return_value={"running": False, "oom_killed": False}):
            with patch.object(self.stack, "request") as request:
                with self.assertRaisesRegex(smoke.SmokeError, "container is unavailable or stopped"):
                    self.stack.application_ready()
                request.assert_not_called()

    def test_diagnostics_before_cleanup_are_allowlisted(self):
        calls = []

        def docker(*args, **_):
            if args[1] == "inspect":
                state = {"Status": "exited", "Running": False, "ExitCode": 137, "OOMKilled": True,
                         "Health": {"Status": "unhealthy", "Log": [{"Output": "setup-token-canary"}]}}
                return subprocess.CompletedProcess(args, 0, json.dumps(state), "")
            return subprocess.CompletedProcess(args, 0, "FATAL: password authentication failed setup-token-canary", "postgres://user:canary@db")

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            output = path / "diagnostics.json"

            original = smoke.Stack.diagnose

            def record(stack, *args):
                calls.append("diagnose")
                original(stack, *args)

            with (patch.object(smoke.Stack, "configure"), patch.object(smoke.Stack, "start_db"),
                  patch.object(smoke.Stack, "diagnose", record), patch.object(smoke.Stack, "cleanup", side_effect=lambda: calls.append("cleanup")),
                  patch.object(smoke, "docker", side_effect=docker), contextlib.redirect_stderr(io.StringIO()) as stderr):
                with self.assertRaises(smoke.SmokeError):
                    with smoke.isolated(path / "fresh", "unused", output) as stack:
                        stack.last_http_probe = {"outcome": "connection-refused"}
                        raise smoke.SmokeError("fixture failure")
            self.assertEqual(calls, ["diagnose", "cleanup"])
            self.assertEqual(json.loads(output.read_text()), json.loads(stderr.getvalue()))
            self.assertNotIn("canary", output.read_text())
            evidence = json.loads(output.read_text())
            self.assertEqual(evidence["step"], "database-startup")
            self.assertEqual(evidence["last_http_probe"], {"outcome": "connection-refused"})
            for name in ("app", "postgres"):
                self.assertEqual(evidence["containers"][name]["state"],
                                 {"status": "exited", "running": False, "exit_code": 137, "oom_killed": True, "health": "unhealthy"})
                self.assertIn("database-authentication", evidence["containers"][name]["log_categories"])


if __name__ == "__main__":
    unittest.main()
