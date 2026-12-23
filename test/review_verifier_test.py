"""Host-side checks for the local review verifier, without a Docker daemon."""
import hashlib
import importlib.util
import io
import json
import os
import re
import runpy
import signal
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("review", ROOT / "scripts/verify-review.py")
review = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(review)
IMAGE = "sha256:" + "1" * 64


class ReviewTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.repo = self.folder / "repo"
        self.repo.mkdir()
        self.git("init", "-q")
        (self.repo / "file").write_text("committed")
        self.head = self.save()

    def git(self, *args):
        return subprocess.check_output(["git", "-C", self.repo, "-c", "user.name=fixture",
                                        "-c", "user.email=fixture@example.test", *args], env=review.ENV).decode().strip()

    def save(self):
        self.git("add", ".")
        self.git("commit", "-q", "-m", "fixture")
        return self.git("rev-parse", "HEAD")

    def test_no_transport_even_without_lazy_fetch_guard(self):
        # Even a valid local remote must be unreachable to the verifier.
        with patch.dict(review.ENV):
            review.ENV.pop("GIT_NO_LAZY_FETCH")
            with self.assertRaisesRegex(review.Refused, "missing_object_or_git_error"):
                review.git(self.repo, "ls-remote", self.repo.as_uri())

    def test_committed_snapshot_ignores_dirty_files_and_rejects_ref_aliases(self):
        (self.repo / "file").write_text("dirty")
        with tempfile.TemporaryFile() as handle:
            review.snapshot(self.repo, self.head, handle)
            self.assertIn(b"committed", handle.read())
        for ref in ["HEAD", "main", "a" * 39, self.head + "^", self.git("rev-parse", "HEAD^{tree}")]:
            with self.assertRaises(review.Refused):
                review.commit(self.repo, ref)

    def test_export_drift(self):
        (self.repo / ".gitattributes").write_text("file export-ignore\n")
        with tempfile.TemporaryFile() as output, self.assertRaisesRegex(review.Refused, "incomplete_export"):
            review.snapshot(self.repo, self.save(), output)

    def test_parity_and_peer_drift(self):
        location = self.repo / review.CONTRACT
        location.mkdir(parents=True)
        (location / "suite.mjs").write_bytes(b"suite")
        canonical = self.save()
        (location / "source.json").write_text(json.dumps({
            "source_repository": "AgentWorkforce/relay-control", "source_commit": canonical,
            "suite_sha256": hashlib.sha256(b"suite").hexdigest()}))
        for prefix in ["src/human-inbox", "packages/web/lib/human-inbox"]:
            directory = self.repo / prefix
            directory.mkdir(parents=True)
            for name in ["choices.ts", "task-ledger.ts"]:
                (directory / name).write_text('from "./engine.js"' if prefix.startswith("src") else 'from "./engine"')
        head = self.save()
        with patch.object(review, "PEER", head):
            self.assertEqual(review.parity(self.repo, head, self.repo)["canonical"], canonical)
            (self.repo / "src/human-inbox/choices.ts").write_text("changed")
            with self.assertRaisesRegex(review.Refused, "adapter_mismatch"):
                review.parity(self.repo, self.save(), self.repo)

    def test_runtime_policy_reads_exact_commit_and_matches_lock(self):
        def manifests(engine, locked):
            (self.repo / "package.json").write_text(json.dumps({"engines": {"node": engine}}))
            (self.repo / "package-lock.json").write_text(json.dumps({"packages": {"": {"engines": {"node": locked}}}}))
            return self.save()

        old = manifests(">=22", ">=22")
        new = manifests(">=24.5.0", ">=24.5.0")
        with self.assertRaisesRegex(review.Refused, "node_engine_lock_mismatch"):
            review.control_engine(self.repo, manifests(">=24.5.0", ">=22"))
        for engine in (">=24", ">=22 || >=24.5.0", None, [">=22"]):
            with self.assertRaisesRegex(review.Refused, "unsupported_node_engine"):
                review.control_engine(self.repo, manifests(engine, engine))
        self.assertEqual(review.control_engine(self.repo, old), ">=22")
        self.assertEqual(review.control_engine(self.repo, new), ">=24.5.0")

    def test_native_and_container_runtime_guards_agree(self):
        with self.assertRaisesRegex(review.Refused, "invalid_lane_engine"):
            review.command("test", IMAGE, 1, "cloud", ">=24.5.0")
        for lane, engine in [("control", ">=22"), ("cloud", ">=22"), ("control", ">=24.5.0")]:
            command = review.command("test", IMAGE, 1, lane, engine)
            pattern = review.NODE_PATTERNS[engine]
            self.assertIn("REVIEW_NODE_PATTERN=" + pattern, command)
            guard = command[-4].split("runtime=$(node --version)", 1)[1].split("mkdir /work/", 1)[0]
            for runtime in ["v22.23.2", "v24.4.99", "v24.5.0", "v24.20.0", "v24.5.0-rc.1", "v25.0.0", ""]:
                allowed = runtime in (["v22.23.2"] if engine == ">=22" else ["v24.5.0", "v24.20.0"])
                self.assertEqual(bool(re.fullmatch(pattern, runtime)), allowed)
                result = subprocess.run(["bash", "-euc", guard],
                                        env={"runtime": runtime, "REVIEW_NODE_PATTERN": pattern})
                self.assertEqual(result.returncode == 0, allowed, (lane, engine, runtime))

    def test_container_boundary(self):
        cmd = review.command("test", IMAGE, 3, "control", ">=22")
        for required in ["--network=none", "--read-only", "--pull=never", "--user=1000:1000",
                         "--cpus=3", "--cap-drop=ALL", "--security-opt=no-new-privileges"]:
            self.assertIn(required, cmd)
        self.assertFalse({"--mount", "--volume", "-v", "--privileged", "-e"} & set(cmd))
        self.assertFalse({"AWS_PROFILE", "PGHOST", "GITHUB_TOKEN", "NODE_OPTIONS", "HOME", "DOCKER_HOST"} & review.ENV.keys())
        for image, jobs in [("latest", 1), (IMAGE, 0), (IMAGE, 9)]:
            with self.assertRaises(review.Refused):
                review.command("test", image, jobs, "control", ">=22")

    def test_both_synthetic_checks_are_mandatory(self):
        shell = review.command("test", IMAGE, 3, "control", ">=22")[-4]
        for suite in ("response-policy-synthetic", "core-observation-enrollment"):
            self.assertTrue((ROOT / "test" / (suite + ".test.mjs")).is_file())
            self.assertIn("node --test --test-concurrency=1 test/" + suite + ".test.mjs", shell.splitlines())

    def test_control_does_not_delegate_checks_to_package_scripts(self):
        shell = review.command("test", IMAGE, 3, "control", ">=22")[-4]
        control = shell.split("[[ $lane = control", 1)[1]
        self.assertIn("./node_modules/.bin/tsc -p tsconfig.json --noEmit", control.splitlines())
        self.assertIn("POSTGRES_ADMIN_URL=postgres://postgres@127.0.0.1:5432/postgres "
                      "bash scripts/test-postgres-suites.sh", control.splitlines())
        self.assertEqual([line for line in control.splitlines() if "npm " in line],
                         ["npm ci --offline --ignore-scripts --no-audit --no-fund"])

    def test_native_refuses_stale_installed_packages_despite_matching_checkout(self):
        verify = runpy.run_path(str(ROOT / "scripts/review-native.py"))["verify_dependencies"]
        modules = self.folder / "external"
        (modules / ".bin").mkdir(parents=True)
        (modules / ".bin/tsx").touch()
        (self.repo / "node_modules").symlink_to(modules, target_is_directory=True)
        lock = json.dumps({"packages": {"": {}, "node_modules/mailer": {"version": "2.0.0"},
                                       "node_modules/optional": {"version": "1.0.0", "optional": True}}}).encode()
        (self.repo / "package-lock.json").write_bytes(lock)
        (modules / "mailer").mkdir()
        manifest = modules / "mailer/package.json"
        with self.assertRaisesRegex(ValueError, "missing or stale"):
            verify(self.repo, lock)
        manifest.write_text('{"version":"1.0.0"}')
        with self.assertRaisesRegex(ValueError, "missing or stale"):
            verify(self.repo, lock)
        manifest.write_text('{"version":"2.0.0"}')
        verify(self.repo, lock)

    def test_native_cluster_stops_on_api_failure(self):
        native = runpy.run_path(str(ROOT / "scripts/review-native.py"))
        with patch.object(subprocess, "run") as run, patch.object(subprocess, "Popen") as start:
            run.return_value.returncode = 0
            start.return_value.poll.return_value = None
            with self.assertRaisesRegex(ValueError, "api failed"):
                with native["cluster"](self.folder, Path("/pg-bin"), {}):
                    raise ValueError("api failed")
            init = run.call_args_list[0].args[0]
            self.assertIn("--auth-local=trust", init)
            self.assertIn("--auth-host=reject", init)
            cmd = start.call_args.args[0]
            self.assertEqual(cmd[cmd.index("-h")+1], "")
            self.assertEqual(cmd[cmd.index("-k")+1], self.folder)
            start.return_value.send_signal.assert_called_once_with(signal.SIGINT)
            start.return_value.wait.assert_called_once_with(timeout=15)

    def test_deadline_and_bounded_output(self):
        with tempfile.TemporaryFile() as source:
            log = io.BytesIO()
            code = review.run_bounded([sys.executable, "-c", "print('a'*9000000);exit(3)"],
                                      source, log, time.monotonic() + 15)
            self.assertEqual((code, len(log.getvalue())), (3, 8388608))
            with self.assertRaisesRegex(review.Refused, "deadline"):
                review.run_bounded([sys.executable, "-c", "import time;time.sleep(30)"],
                                   source, log, time.monotonic() + 0.1)

    def test_failure_stops_and_cleans_only_generated_container(self):
        with patch.object(review, "run_bounded", side_effect=review.Refused("deadline")), \
                patch.object(review, "snapshot"), patch.object(review.subprocess, "run") as cleanup:
            with self.assertRaisesRegex(review.Refused, "deadline"):
                review.run_lane("control", self.repo, self.head, IMAGE, 1, time.monotonic()+10, self.folder, ">=22")
            args = cleanup.call_args.args[0]
            self.assertEqual(args[-3:-1], ["rm", "--force"])
            self.assertRegex(args[-1], "^control-review-[0-9a-f]{32}$")

    def test_evidence_never_overwrites_or_accepts_a_failed_lane(self):
        (self.repo / "scripts").mkdir()
        (self.repo / "scripts/review-checks.sh").write_text("exit 1")
        evidence = self.folder / "result"
        argv = ["review", "--cloud", str(self.repo), "--control-image", IMAGE, "--cloud-image", IMAGE,
                "--head", self.head, "--base", self.head, "--evidence", str(evidence)]
        with patch.object(sys, "argv", argv), patch.object(review, "ROOT", self.repo), \
                patch.object(review.signal, "signal"), patch.object(os, "umask"):
            self.assertEqual(review.main(), 1)
            result = json.loads(evidence.read_bytes())
            self.assertEqual(result["result"], "failed")
            self.assertEqual(result["error"], "empty_review")
            self.assertEqual(set(result["checks"].values()), {"not_run"})
            with self.assertRaises(FileExistsError):
                review.main()


if __name__ == "__main__":
    unittest.main()
