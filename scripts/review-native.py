"""Smoke-test a trusted Control commit locally. This is not a sandbox or a CI status."""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import signal
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
review = runpy.run_path(str(HERE / "verify-review.py"))
ROOT = HERE.parent


@contextlib.contextmanager
def cluster(folder, pg, env):
    data = folder / "pg"
    subprocess.run([pg / "initdb", "-D", data, "-U", "postgres", "--no-locale", "--encoding=UTF8",
                    "--auth-local=trust", "--auth-host=reject"], env=env, check=True,
                   stdout=subprocess.DEVNULL, timeout=60)
    with (folder / "postgres.log").open("xb") as log:
        proc = subprocess.Popen([pg / "postgres", "-D", data, "-h", "", "-k", folder,
                                 "-c", "unix_socket_permissions=0700", "-c", "max_locks_per_transaction=256"],
                                env=env, stdout=log, stderr=log, start_new_session=True)
        try:
            deadline = time.monotonic() + 20
            while proc.poll() is None and time.monotonic() < deadline:
                if subprocess.run([pg / "pg_isready", "-qh", folder, "-U", "postgres", "-d", "postgres"],
                                  env=env, timeout=5).returncode == 0:
                    yield
                    return
                time.sleep(0.15)
            raise RuntimeError("private PostgreSQL startup failed")
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGINT)
                try:
                    proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    proc.send_signal(signal.SIGQUIT)
                    proc.wait(timeout=10)


def verify_dependencies(deps, lock):
    if not (deps / "node_modules/.bin/tsx").is_file() or lock != (deps / "package-lock.json").read_bytes():
        raise ValueError("provide a trusted checkout with the same package lock and installed dependencies")
    # A matching checkout can still point node_modules at a stale installation.
    # Check installed metadata before executing the tests. This does not attest package contents.
    for name, entry in json.loads(lock)["packages"].items():
        if not name:
            continue
        if not name.startswith("node_modules/") or ".." in Path(name).parts:
            raise ValueError("unexpected package path")
        package = deps / name
        if entry.get("optional") and not package.exists():
            continue
        manifest = package / "package.json"
        if not manifest.is_file() or json.loads(manifest.read_bytes())["version"] != entry["version"]:
            raise ValueError(f"installed package missing or stale: {name}")


def run(args, folder):
    tree = review["commit"](ROOT, args.trusted_head)
    engine = review["control_engine"](ROOT, args.trusted_head)
    src = folder / "source"
    src.mkdir()
    env = {"HOME": str(folder), "TMPDIR": str(folder), "PATH": os.environ["PATH"], "LC_ALL": "C"}
    with tempfile.TemporaryFile(dir=folder) as archive:
        review["snapshot"](ROOT, args.trusted_head, archive)
        subprocess.run(["tar", "-xf", "-"], stdin=archive, cwd=src, env=env, check=True, timeout=60)
    deps = args.dependencies.resolve(strict=True)
    lock = (src / "package-lock.json").read_bytes()
    verify_dependencies(deps, lock)
    (src / "node_modules").symlink_to(deps / "node_modules", target_is_directory=True)
    fixture = src / ".review-api-smoke.mjs"
    with fixture.open("xb") as out:
        out.write((HERE / "review-api-smoke.mjs").read_bytes())
    pg = args.pg_bin.resolve(strict=True)

    def output(*cmd, timeout=30):
        return subprocess.check_output(cmd, cwd=src, env=env, timeout=timeout, text=True).strip()

    node = output("node", "--version")
    version = output(pg / "postgres", "--version")
    if not re.fullmatch(review["NODE_PATTERNS"][engine], node):
        raise ValueError(f"unsupported review runtime {node} for Control engine {engine}")
    if not version.startswith("postgres (PostgreSQL) 15."):
        raise ValueError("requires PostgreSQL 15")
    synthetic = output("node", "--test", "--test-reporter=tap", "--test-concurrency=1", "test/response-policy-synthetic.test.mjs",
                       "test/core-observation-enrollment.test.mjs")
    if "# skipped 0" not in synthetic or "# fail 0" not in synthetic:
        raise RuntimeError("incomplete synthetic tests")
    with cluster(folder, pg, env):
        api = json.loads(output("node", "--import", "tsx", fixture, folder, timeout=90))
    return {"kind": "trusted-local-smoke", "head": args.trusted_head, "tree": tree, "node": node,
            "postgres": version, "dependency_lock": hashlib.sha256(lock).hexdigest(),
            "synthetic": next(line for line in synthetic.splitlines() if line.startswith("# pass ")), "api": api}


def interrupt(signum, frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trusted-head", required=True, help="full reviewed commit SHA, never untrusted code")
    parser.add_argument("--dependencies", type=Path, required=True, help="trusted existing Control checkout")
    parser.add_argument("--pg-bin", type=Path, required=True)
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGHUP, interrupt)
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="control-") as temp:
        evidence = run(args, Path(temp))
    print(json.dumps(evidence, sort_keys=True))
