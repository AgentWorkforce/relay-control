"""Local verification only; never contacts GitHub or creates an app."""

import io
import json
from pathlib import Path
import stat
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import urlopen
from html.parser import HTMLParser

import recreate


class ManifestInput(HTMLParser):
    manifest = None

    def handle_starttag(self, tag, attributes):
        attrs = dict(attributes)
        if tag == "input" and attrs.get("name") == "manifest":
            self.manifest = json.loads(attrs["value"])


class RecreationTests(unittest.TestCase):
    def test_manifest_matches_captured_settings(self):
        manifest = json.loads(Path(__file__).with_name("agent-relay-code.manifest.json").read_text())
        self.assertEqual(manifest["default_permissions"], {
            "actions": "write", "checks": "read", "statuses": "read",
            "contents": "write", "deployments": "read", "issues": "write",
            "metadata": "read", "packages": "read", "pull_requests": "write",
            "repository_hooks": "write", "workflows": "write", "members": "read",
        })
        self.assertEqual(set(manifest["default_events"]), {
            "installation_target", "meta", "deployment_status", "issue_comment",
            "issues", "pull_request", "pull_request_review",
            "pull_request_review_comment", "pull_request_review_thread", "push",
        })
        self.assertTrue(manifest["public"])
        self.assertTrue(manifest["request_oauth_on_install"])
        self.assertTrue(manifest["setup_on_update"])
        self.assertTrue(manifest["hook_attributes"]["active"])
        self.assertNotIn("redirect_url", manifest)

    def test_local_registration_and_mocked_conversion(self):
        root = Path(__file__).resolve().parent
        bound = threading.Event()
        real_server = recreate.HTTPServer
        servers = []
        errors = []

        def server_factory(*args):
            server = real_server(*args)
            servers.append(server)
            bound.set()
            return server

        def run():
            try:
                recreate.main()
            except BaseException as error:
                errors.append(error)

        with tempfile.TemporaryDirectory(dir=root) as temporary:
            arguments = ["recreate.py", "--name", 'Test App <&"', "--port", "0",
                         "--output-dir", temporary,
                         "--webhook-url", "https://hooks.example.test/github",
                         "--callback-url", "https://auth.example.test/callback",
                         "--setup-url", "https://auth.example.test/setup"]
            fake_credentials = {"id": 123, "client_secret": "test-only", "pem": "test-only"}
            with patch("sys.argv", arguments), \
                 patch.object(recreate, "HTTPServer", server_factory), \
                 patch.object(recreate.secrets, "token_urlsafe", return_value="test-state"), \
                 patch.object(recreate, "urlopen", return_value=io.BytesIO(
                     json.dumps(fake_credentials).encode())) as conversion:
                worker = threading.Thread(target=run, daemon=True)
                worker.start()
                self.assertTrue(bound.wait(timeout=3))
                base = f"http://127.0.0.1:{servers[0].server_port}"
                try:
                    with self.assertRaises(HTTPError) as refused:
                        urlopen(base + "/callback?state=wrong&code=not-real", timeout=3)
                    self.assertEqual(refused.exception.code, 403)
                    conversion.assert_not_called()
                    with urlopen(base + "/start/test-state", timeout=3) as response:
                        parser = ManifestInput()
                        parser.feed(response.read().decode())
                        self.assertEqual(response.headers["Cache-Control"], "no-store")
                    manifest = parser.manifest
                    self.assertEqual(manifest["name"], 'Test App <&"')
                    self.assertEqual(manifest["redirect_url"], base + "/callback")
                    self.assertEqual(manifest["hook_attributes"]["url"], "https://hooks.example.test/github")
                    self.assertEqual(manifest["callback_urls"], ["https://auth.example.test/callback"])
                    self.assertEqual(manifest["setup_url"], "https://auth.example.test/setup")
                    self.assertFalse(manifest["request_oauth_on_install"])
                    with urlopen(base + "/callback?state=test-state&code=fake-code", timeout=3) as response:
                        self.assertIn(b"App registered", response.read())
                    worker.join(timeout=3)
                    self.assertFalse(worker.is_alive())
                    self.assertEqual(errors, [])
                    conversion.assert_called_once()
                    request = conversion.call_args.args[0]
                    self.assertEqual(request.full_url, "https://api.github.com/app-manifests/fake-code/conversions")
                    self.assertEqual(request.method, "POST")
                    files = list(Path(temporary).glob("github-app-*.json"))
                    self.assertEqual(len(files), 1)
                    self.assertEqual(json.loads(files[0].read_text()), fake_credentials)
                    self.assertEqual(stat.S_IMODE(files[0].stat().st_mode), 0o600)
                finally:
                    if worker.is_alive():
                        servers[0].server_close()


if __name__ == "__main__":
    unittest.main()
