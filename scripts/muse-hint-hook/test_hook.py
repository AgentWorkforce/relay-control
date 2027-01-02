import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import urllib.error
from unittest.mock import Mock

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("hint", HERE / "agent-relay-hint.py")
hint = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hint)


class HookTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.url = "https://agentrelay.test/cloud/api/v1/muse-hints/sub_" + "a" * 32
        self.config = self.root / "config.json"
        self.config.write_text(json.dumps({"hint_url": self.url}))
        self.state = self.root / "state"
        self.opener = Mock()

    def tick(self, sequence=0, body=None, status=None):
        if status:
            self.opener.open.side_effect = urllib.error.HTTPError(
                self.url, status, "test", {"Retry-After": "17"}, io.BytesIO())
        else:
            self.opener.open.side_effect = None
            response = Mock(status=200, headers={"ETag": f'"{sequence}"'})
            response.read.return_value = json.dumps(body if body is not None else {"sequence": sequence}).encode()
            self.opener.open.return_value.__enter__ = Mock(return_value=response)
            self.opener.open.return_value.__exit__ = Mock(return_value=False)
        return hint.poll(self.config, self.state, self.opener, now=100)

    def stored(self):
        return json.loads((self.state / "state.json").read_text())

    def test_initial_unchanged_advanced_and_restart(self):
        self.assertEqual(self.tick(7), "silent")
        self.assertEqual(self.tick(7), "silent")
        self.assertEqual(self.tick(status=304), "silent")
        self.assertEqual(self.tick(9), "wake")
        self.assertEqual(self.stored()["last_wake_sequence"], 9)
        self.assertEqual(self.tick(9), "silent")
        request = self.opener.open.call_args.args[0]
        self.assertEqual(request.get_header("If-none-match"), '"9"')
        self.assertIsNone(request.get_header("Authorization"))
        self.assertIsNone(request.get_header("Cookie"))
        self.assertEqual(self.opener.open.call_args.kwargs["timeout"], 3)

    def test_reset_rebaselines_and_next_advance_wakes(self):
        self.tick(8)
        self.assertEqual(self.tick(1), "silent")
        self.assertEqual(self.tick(1), "silent")
        self.assertEqual(self.tick(2), "wake")

    def test_user_agent_is_explicit_on_initial_and_conditional_requests(self):
        for _ in range(2):
            self.tick(4)
            request = self.opener.open.call_args.args[0]
            self.assertEqual(request.get_header("User-agent"),
                             "AgentRelay-MuseHintHook/1.0 (+https://agentrelay.com)")

    def test_errors_preserve_counter(self):
        self.tick(4)
        for status in (403, 404, 503, 302):
            self.assertEqual(self.tick(status=status), f"error:http-{status}")
            self.assertEqual(self.stored()["sequence"], 4)
        for body in ({"sequence": True}, {"sequence": -1}, {"sequence": 1.5},
                     {"sequence": 5, "latest_event_id": "unexpected"}):
            self.assertEqual(self.tick(5, body), "error:invalid-response")
            self.assertEqual(self.stored()["sequence"], 4)
        self.opener.open.side_effect = TimeoutError()
        self.assertEqual(hint.poll(self.config, self.state, self.opener), "error:network")
        self.assertEqual(self.stored()["sequence"], 4)

    def test_retry_after_prevents_requests(self):
        self.tick(4)
        self.assertEqual(self.tick(status=429), "error:http-429")
        self.assertEqual(self.stored()["retry_at"], 117)
        count = self.opener.open.call_count
        self.assertEqual(self.tick(5), "skip:retry-after")
        self.assertEqual(self.opener.open.call_count, count)
        self.assertEqual(hint.poll(self.config, self.state, self.opener, now=118), "wake")

    def test_new_url_rebaselines(self):
        self.tick(10)
        self.config.write_text(json.dumps({"hint_url": self.url[:-1] + "b"}))
        self.assertEqual(self.tick(50), "silent")

    def test_long_poll_is_opt_in(self):
        self.config.write_text(json.dumps({"hint_url": self.url, "wait_seconds": 25}))
        self.tick(4)
        self.assertTrue(self.opener.open.call_args.args[0].full_url.endswith("?wait=25"))
        self.assertEqual(self.opener.open.call_args.kwargs["timeout"], 28)

    def test_invalid_urls_make_no_requests(self):
        for url in (self.url.replace("https:", "http:"), self.url + "?token=bad",
                    self.url.replace("https://", "https://user:pass@")):
            self.config.write_text(json.dumps({"hint_url": url}))
            self.assertEqual(hint.poll(self.config, self.state, self.opener), "error:configuration")
        self.opener.open.assert_not_called()

    def test_shell_dry_run_has_one_silent_decision_and_no_state(self):
        runtime = self.root / "runtime.sh"
        runtime.write_text('silent() { echo "silent:$1"; exit 0; }\nwake() { echo "wake"; exit 0; }\n')
        result = subprocess.run(["bash", str(HERE / "agent-relay-hint.sh")],
                                env={**os.environ, "HATCH_HOOK_RUNTIME": str(runtime), "HATCH_HOOK_DRY_RUN": "1"},
                                capture_output=True, text=True, check=True)
        self.assertEqual(len(result.stdout.splitlines()), 1)
        self.assertTrue(result.stdout.startswith("silent:"))
        self.assertFalse(self.state.exists())

    def test_403_reaches_hook_log_without_wake_or_false_baseline(self):
        scripts = self.root / "hooks/scripts"
        scripts.mkdir(parents=True)
        for name in ("agent-relay-hint.py", "agent-relay-hint.sh"):
            (scripts / name).write_text((HERE / name).read_text())
        state = self.root / "hooks/state/agent-relay-hint"
        state.mkdir(parents=True)
        (state / "config.json").write_text(self.config.read_text())
        # Inject a mock transport into the real Python subprocess. No network.
        (self.root / "sitecustomize.py").write_text('''
import io
import urllib.error
import urllib.request
class Forbidden:
    def open(self, request, timeout):
        raise urllib.error.HTTPError(request.full_url, 403, "private failure detail", {},
                                     io.BytesIO(b"private response body"))
urllib.request.build_opener = lambda *args: Forbidden()
''')
        runtime = self.root / "runtime.sh"
        runtime.write_text('silent() { echo "silent:$1"; exit 0; }\nwake() { echo "wake"; exit 0; }\n')
        result = subprocess.run(["bash", str(scripts / "agent-relay-hint.sh")],
                                env={**os.environ, "PYTHONPATH": str(self.root),
                                     "HATCH_HOOK_RUNTIME": str(runtime), "HATCH_HOOK_DRY_RUN": "0"},
                                capture_output=True, text=True, check=True)
        self.assertEqual(result.stdout.strip(),
                         "silent:Agent Relay hint check failed: HTTP 403; installation is not verified")
        self.assertEqual(result.stderr, "")
        self.assertNotIn(self.url, result.stdout)
        self.assertFalse((state / "state.json").exists())

    def test_paste_document_contains_exact_script_copies(self):
        document = (HERE / "INSTALL.md").read_text()
        for name, language in (("agent-relay-hint.sh", "bash"), ("agent-relay-hint.py", "python")):
            block = document.split(f"## hooks/scripts/{name}\n", 1)[1]
            copy = block.split(f"```{language}\n", 1)[1].split("```", 1)[0]
            self.assertEqual(copy, (HERE / name).read_text())


if __name__ == "__main__":
    unittest.main()
