#!/usr/bin/env python3
"""Serve a local GitHub App manifest registration flow; Python standard library only."""

import argparse
import html
import json
import os
from pathlib import Path
import re
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, quote, urlsplit
from urllib.request import Request, urlopen


def registration_page(manifest, organization, state):
    target = (
        "https://github.com/organizations/"
        + quote(organization, safe="")
        + "/settings/apps/new?state="
        + quote(state, safe="")
    )
    payload = html.escape(json.dumps(manifest), quote=True)
    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="referrer" content="no-referrer"><title>Recreate Agent Relay Code</title>
<style>body{{font:17px system-ui;max-width:850px;margin:60px auto;padding:24px}}
pre{{white-space:pre-wrap;overflow-wrap:anywhere}}button{{padding:12px;font-size:17px}}</style>
<h1>Recreate Agent Relay Code</h1>
<p>Organization: <strong>{html.escape(organization)}</strong>.
App name: <strong>{html.escape(manifest['name'])}</strong>.</p>
<p>Review the configuration below. Continue opens GitHub's registration page;
the app is created only when you choose Create GitHub App there.</p>
<p>After creation, this local helper exchanges the one-time code and saves the new
credentials locally. Configure the webhook receiver with the new webhook secret.</p>
<form method="post" action="{html.escape(target, quote=True)}">
<input type="hidden" name="manifest" value="{payload}">
<button>Continue to GitHub</button></form>
<h2>Manifest</h2><pre>{html.escape(json.dumps(manifest, indent=2))}</pre></html>"""


def save_conversion(code, destination):
    # Reserve the private file before consuming GitHub's single-use code.
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as output:
        request = Request(
            "https://api.github.com/app-manifests/"
            + quote(code, safe="")
            + "/conversions",
            data=b"",
            method="POST",
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": "agent-relay-code-manifest-helper",
                "X-GitHub-Api-Version": "2026-03-10",
            },
        )
        with urlopen(request, timeout=30) as response:
            raw = response.read().decode("utf-8")
        # Persist the entire successful response before inspecting it.
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())
    return json.loads(raw)


def main():
    root = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name", required=True, help="A globally unique GitHub App name")
    parser.add_argument("--org", default="AgentWorkforce")
    parser.add_argument("--webhook-url", required=True, help="This environment's GitHub webhook receiver")
    parser.add_argument("--callback-url", help="Override the captured OAuth callback URL")
    parser.add_argument("--setup-url", help="Post-install setup URL; uses setup instead of install-time OAuth")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--output-dir", type=Path, default=root / "generated")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})", args.org):
        parser.error("--org must be a GitHub organization login")
    manifest = json.loads((root / "agent-relay-code.manifest.json").read_text())
    manifest["name"] = args.name
    manifest["hook_attributes"]["url"] = args.webhook_url
    if args.callback_url:
        manifest["callback_urls"] = [args.callback_url]
    if args.setup_url:
        manifest["setup_url"] = args.setup_url
        manifest["request_oauth_on_install"] = False
    urls = manifest["callback_urls"] + [manifest["hook_attributes"]["url"]]
    if args.setup_url:
        urls.append(args.setup_url)
    for url in urls:
        if (urlsplit(url).scheme != "https" or not urlsplit(url).netloc
                or (urlsplit(url).hostname or "").endswith(".invalid")):
            parser.error("Webhook, OAuth callback and setup URLs must be absolute HTTPS URLs")
    args.output_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    state = secrets.token_urlsafe(32)
    destination = args.output_dir.resolve() / ("github-app-" + secrets.token_hex(8) + ".json")

    class Handler(BaseHTTPRequestHandler):
        complete = False

        def log_message(self, *unused):
            pass  # Do not log callback codes or query strings.

        def send_page(self, status, body):
            data = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.headers.get("Host") != f"127.0.0.1:{self.server.server_port}":
                self.send_page(400, "Unexpected host")
                return
            parsed = urlsplit(self.path)
            if parsed.path == "/start/" + state:
                self.send_page(200, registration_page(manifest, args.org, state))
                return
            params = parse_qs(parsed.query)
            if parsed.path != "/callback" or not secrets.compare_digest(
                params.get("state", [""])[0], state
            ):
                self.send_page(403, "Invalid callback state")
                return
            codes = params.get("code", [])
            if len(codes) != 1 or not codes[0]:
                self.send_page(400, "GitHub did not return a registration code")
                return
            try:
                save_conversion(codes[0], destination)
            except Exception as error:
                # Never include exception text: it can contain the single-use code.
                print(f"Conversion failed ({type(error).__name__}); inspect {destination}.")
                self.send_page(502, "Conversion failed. Check the terminal and GitHub App settings. "
                               "Do not create another app just to retry credential setup.")
                Handler.complete = True
                return
            print(f"New credentials saved with mode 0600: {destination}")
            self.send_page(200, "<h1>App registered</h1><p>New credentials were saved locally. "
                           "See the terminal for the file path and README.md for the remaining settings.</p>")
            Handler.complete = True

    with HTTPServer(("127.0.0.1", args.port), Handler) as server:
        manifest["redirect_url"] = f"http://127.0.0.1:{server.server_port}/callback"
        print(f"Open http://127.0.0.1:{server.server_port}/start/{state}")
        print("Leave this terminal running until GitHub redirects back. Ctrl+C cancels.")
        while not Handler.complete:
            server.handle_request()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped.")
