#!/usr/bin/env python3
"""Credential-free hint check. Only the Muse worker uses OAuth and reads messages."""
import fcntl
import json
import os
from pathlib import Path
import re
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

USER_AGENT = "AgentRelay-MuseHintHook/1.0 (+https://agentrelay.com)"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def save(path, state):
    fd, name = tempfile.mkstemp(prefix=".hint-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(state, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def poll(config_path, state_dir, opener=None, now=None):
    now = time.time() if now is None else now
    config = json.loads(config_path.read_text())
    url = config["hint_url"]
    parsed = urllib.parse.urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment
            or not re.fullmatch(r"(?:/cloud)?/api/v1/muse-hints/sub_[a-f0-9]{32}", parsed.path)):
        return "error:configuration"
    wait = config.get("wait_seconds", 0)
    if type(wait) is not int or wait not in (0, 25):
        return "error:configuration"
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (state_dir / "lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return "skip:busy"
        path = state_dir / "state.json"
        try:
            state = json.loads(path.read_text())
        except (FileNotFoundError, ValueError):
            state = {}
        if state.get("hint_url") != url:
            state = {"hint_url": url}
        previous = state.get("sequence")
        if type(previous) is not int or not 0 <= previous <= 2**53 - 1:
            previous = None
        if state.get("retry_at", 0) > now:
            return "skip:retry-after"
        headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
        if previous is not None:
            headers["If-None-Match"] = f'"{previous}"'
        request = urllib.request.Request(url + ("?wait=25" if wait else ""), headers=headers)
        opener = opener or urllib.request.build_opener(NoRedirect())
        try:
            with opener.open(request, timeout=28 if wait else 3) as response:
                if response.status != 200:
                    return f"error:http-{response.status}"
                raw = response.read(1025)
                if len(raw) > 1024:
                    return "error:invalid-response"
                body = json.loads(raw)
                if not isinstance(body, dict) or set(body) != {"sequence"}:
                    return "error:invalid-response"
                sequence = body["sequence"]
                if type(sequence) is not int or not 0 <= sequence <= 2**53 - 1:
                    return "error:invalid-response"
                if response.headers.get("ETag") != f'"{sequence}"':
                    return "error:invalid-response"
        except urllib.error.HTTPError as error:
            if error.code == 429:
                retry = error.headers.get("Retry-After", "60")
                seconds = int(retry) if re.fullmatch(r"[0-9]{1,6}", retry) else 60
                state["retry_at"] = now + max(5, min(seconds, 3600))
                save(path, state)
            # Errors preserve the accepted sequence and remain visible to the
            # Bash adapter. Emit only the status, never URL/body/exception text.
            error.close()
            if error.code == 304:
                return "silent" if previous is not None else "error:invalid-response"
            return f"error:http-{error.code}"
        except (urllib.error.URLError, TimeoutError):
            return "error:network"
        advanced = previous is not None and sequence > previous
        state.pop("retry_at", None)
        state["sequence"] = sequence
        # Durable receipt precedes the wake. It is diagnostic, not an inbox
        # cursor: the OAuth worker and backup poll retain their shared cursor.
        if advanced:
            state["last_wake_sequence"] = sequence
        save(path, state)
        # First run and a lower counter establish a baseline without a wake.
        return "wake" if advanced else "silent"


def main():
    os.umask(0o077)
    hooks = Path(__file__).resolve().parent.parent
    try:
        print(poll(hooks / "state/agent-relay-hint/config.json",
                   hooks / "state/agent-relay-hint"))
    except Exception:
        # Fail closed without printing endpoint, response bodies or secrets.
        print("error:check-failed")


if __name__ == "__main__":
    main()
