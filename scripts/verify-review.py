#!/usr/bin/env python3
"""Run local review checks from a trusted checkout. Never write Git or GitHub state."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
HEX = r"[0-9a-f]{40}"
PEER = "99f7a2bfbb19e665b17ef7eecd463c5aa21ea395"
CONTRACT = "contracts/owner-inbox/v1/"
# Never pass credentials, agent sockets, Git overrides or a remote Docker context.
ENV = {"PATH": os.environ["PATH"], "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": "",
       "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}


class Refused(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def git(repo, *args, out=subprocess.PIPE):
    result = subprocess.run(["git", "-C", repo, *args], env=ENV, stdin=subprocess.DEVNULL,
                            stdout=out, stderr=subprocess.DEVNULL, timeout=90)
    require(result.returncode == 0, "missing_object_or_git_error")
    return result.stdout


def commit(repo, sha):
    require(re.fullmatch(HEX, sha) and git(repo, "cat-file", "-t", sha) == b"commit\n", "invalid_commit")
    return git(repo, "rev-parse", sha + "^{tree}").decode().strip()


# Trusted runner policy, shared with review-native.py. These patterns use
# only syntax common to Python re and Bash ERE. Never execute a candidate's
# version selector or forward its engine string into a command.
NODE_PATTERNS = {
    ">=22": r"^v22[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)$",
    ">=24.5.0": r"^v24[.]([5-9]|[1-9][0-9]+)[.](0|[1-9][0-9]*)$",
}


def control_engine(repo, head):
    try:
        manifest = json.loads(git(repo, "cat-file", "blob", head + ":package.json"))
        lock = json.loads(git(repo, "cat-file", "blob", head + ":package-lock.json"))
        engine = manifest["engines"]["node"]
        locked = lock["packages"][""]["engines"]["node"]
    except (KeyError, TypeError, ValueError):
        raise Refused("invalid_node_engine") from None
    require(isinstance(engine, str) and engine in NODE_PATTERNS, "unsupported_node_engine")
    require(locked == engine, "node_engine_lock_mismatch")
    return engine


def parity(repo, head, cloud):
    def read(source, ref, name):
        return git(source, "cat-file", "blob", ref + ":" + name)

    pin = read(repo, head, CONTRACT + "source.json")
    require(pin == read(cloud, PEER, CONTRACT + "source.json"), "peer_pin_mismatch")
    meta = json.loads(pin)
    canonical = meta["source_commit"]
    require(meta["source_repository"] == "AgentWorkforce/relay-control", "wrong_contract_repository")
    commit(repo, canonical)
    suite = read(repo, head, CONTRACT + "suite.mjs")
    digest = hashlib.sha256(suite).hexdigest()
    require(digest == meta["suite_sha256"] and suite == read(repo, canonical, CONTRACT + "suite.mjs")
            and suite == read(cloud, PEER, CONTRACT + "suite.mjs"), "suite_mismatch")

    def norm(data):
        return re.sub(rb'(from "\.\.?/[^"\n]+)\.js"', rb'\1"', data)

    for module in ["task-ledger.ts", "choices.ts"]:
        require(norm(read(repo, head, "src/human-inbox/" + module))
                == norm(read(cloud, PEER, "packages/web/lib/human-inbox/" + module)), "adapter_mismatch")
    return {"canonical": canonical, "suiteSha256": digest}


def snapshot(repo, sha, archive):
    # Never run a candidate checkout hook or unpack untrusted paths on the host.
    # Detect export-ignore, export-subst, line-ending changes and submodules.
    expected = {}
    for entry in git(repo, "ls-tree", "-rz", sha).split(b"\0")[:-1]:
        header, name = entry.split(b"\t", 1)
        mode, kind, oid = header.split()
        require(kind == b"blob" and mode in (b"100644", b"100755", b"120000"), "unsupported_tree_entry")
        expected[name.decode()] = mode, oid.decode()
    git(repo, "archive", "--format=tar", sha, out=archive)
    archive.seek(0)
    with tarfile.open(fileobj=archive, mode="r:") as tar:
        for item in tar:
            if item.isdir():
                continue
            require(item.name in expected, "extra_export_entry")
            mode, oid = expected.pop(item.name)
            if item.issym():
                require(mode == b"120000", "wrong_link")
                data = item.linkname.encode()
            else:
                require(item.isfile() and mode == (b"100755" if item.mode & 0o111 else b"100644"), "wrong_file_mode")
                data = tar.extractfile(item).read()
            actual = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
            require(actual == oid, "export_content_changed")
    require(not expected, "incomplete_export")
    archive.seek(0)


def command(name, image, jobs, lane, engine):
    require(re.fullmatch("sha256:[0-9a-f]{64}", image), "pinned_image_required")
    require(1 <= jobs <= 8 and lane in ("control", "cloud"), "invalid_runner")
    require(engine in NODE_PATTERNS and (lane == "control" or engine == ">=22"), "invalid_lane_engine")
    shell = (ROOT / "scripts/review-checks.sh").read_text()
    return ["docker", "--host", "unix:///var/run/docker.sock", "run", "--name", name,
            "--pull=never", "--rm", "--init", "--network=none", "--read-only",
            "--cap-drop=ALL", "--security-opt=no-new-privileges", "--user=1000:1000",
            "--cpus=" + str(jobs), "--pids-limit=512", "--memory=8g", "--log-driver=none",
            "--tmpfs=/work:rw,exec,nosuid,nodev,size=5g,uid=1000,gid=1000,mode=0700",
            "--tmpfs=/tmp:rw,exec,nosuid,nodev,size=1g,mode=1777",
            "--workdir=/work", "--entrypoint=/usr/bin/env", "-i", image, "-i",
            "PATH=/usr/lib/postgresql/15/bin:/usr/local/bin:/usr/bin:/bin", "HOME=/work/home",
            "REVIEW_NODE_PATTERN=" + NODE_PATTERNS[engine],
            "CI=true", "npm_config_offline=true", "npm_config_cache=/work/npm",
            "bash", "-euo", "pipefail", "-c", shell, "review", lane, str(jobs)]


def run_bounded(cmd, archive, stream, deadline):
    # Keep at most 8 MiB per lane. Candidate output is untrusted and stays
    # outside the local evidence JSON and the agent's terminal.
    remaining = 8 * 1024 * 1024
    with subprocess.Popen(cmd, env=ENV, stdin=archive, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT) as proc, selectors.DefaultSelector() as ready:
        try:
            ready.register(proc.stdout, selectors.EVENT_READ)
            while True:
                left = deadline - time.monotonic()
                require(left > 0 and ready.select(left), "deadline")
                block = os.read(proc.stdout.fileno(), 65536)
                if not block:
                    return proc.wait(timeout=max(0, deadline - time.monotonic()))
                if remaining:
                    written = stream.write(block[:remaining])
                    remaining -= written
        finally:
            if proc.poll() is None:
                proc.kill()


def run_lane(lane, repo, sha, image, jobs, deadline, logs, engine):
    name = "control-review-" + uuid.uuid4().hex
    cmd = command(name, image, jobs, lane, engine)
    with tempfile.TemporaryFile() as archive:
        snapshot(repo, sha, archive)
        remaining = deadline - time.monotonic()
        require(remaining > 0, "deadline")
        with (logs / (lane + ".log")).open("xb") as stream:
            try:
                require(run_bounded(cmd, archive, stream, deadline) == 0, lane + "_checks_failed")
            finally:
                # The CLI can die before --rm takes effect. Only remove our own container.
                subprocess.run(cmd[:3] + ["rm", "--force", name], env=ENV, timeout=15,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def verify(args, record, logs):
    require(1 <= args.timeout <= 7200 and 1 <= args.jobs <= 8, "invalid_budget")
    deadline = time.monotonic() + args.timeout
    record.update(head=args.head, base=args.base, cloud=PEER, jobs=args.jobs,
                  controlImage=args.control_image, cloudImage=args.cloud_image)
    record["verifierSha256"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    record["checksSha256"] = hashlib.sha256((ROOT / "scripts/review-checks.sh").read_bytes()).hexdigest()
    for image in [args.control_image, args.cloud_image]:
        require(re.fullmatch("sha256:[0-9a-f]{64}", image), "pinned_image_required")
    record["tree"] = commit(ROOT, args.head)
    commit(ROOT, args.base)
    require(args.base != args.head, "empty_review")
    git(ROOT, "merge-base", "--is-ancestor", args.base, args.head)
    # Route CI contract changes to separate review, never silently follow a
    # candidate-selected suite or a different private peer.
    for path in [".github/workflows/ci.yml", ".github/workflows/owner-inbox-parity.yml",
                 "scripts/test-postgres-suites.sh", "scripts/cloud-import-verify/dry-run.ts"]:
        approved = git(ROOT, "cat-file", "blob", args.base + ":" + path)
        require(approved == git(ROOT, "cat-file", "blob", args.head + ":" + path)
                and approved == (ROOT / path).read_bytes(), "ci_contract_changed")
    require((ROOT / ".github/workflows/owner-inbox-parity.yml").read_text().count("ref: " + PEER) == 1,
            "refresh_trusted_peer_pin")
    record["controlEngine"] = control_engine(ROOT, args.head)
    record["cloudTree"] = commit(args.cloud, PEER)
    record["parity"] = parity(ROOT, args.head, args.cloud)
    for lane, repo, sha, image in [("cloud", args.cloud, PEER, args.cloud_image),
                                   ("control", ROOT, args.head, args.control_image)]:
        record["checks"][lane] = "running"
        run_lane(lane, repo, sha, image, args.jobs, deadline, logs,
                 ">=22" if lane == "cloud" else record["controlEngine"])
        record["checks"][lane] = "passed"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ["head", "base", "control-image", "cloud-image"]:
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--cloud", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--timeout", type=int, default=3600)
    args = parser.parse_args()
    os.umask(0o077)
    start = time.monotonic()
    logs = args.evidence.with_name(args.evidence.name + ".logs")
    record = {"version": 1, "kind": "local-review", "repository": "AgentWorkforce/relay-control",
              "result": "failed", "startedAt": int(time.time()), "checks": {"cloud": "not_run", "control": "not_run"}}

    def interrupted(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupted)
    with args.evidence.open("x") as output:
        try:
            logs.mkdir()
            verify(args, record, logs)
            record["result"] = "passed"
        except Refused as error:
            record["error"] = str(error)
        except (Exception, KeyboardInterrupt) as error:
            record["error"] = type(error).__name__
        finally:
            for name, state in record["checks"].items():
                if state == "running":
                    record["checks"][name] = "failed"
            record["elapsedSeconds"] = round(time.monotonic() - start, 3)
            json.dump(record, output, indent=2)
            output.write("\n")
    return 0 if record["result"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
