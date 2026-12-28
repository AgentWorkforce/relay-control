# Self-hosted MCP Apps

The shared-sessions MCP facade serves the same inline history app as
[Cloud #7451](https://github.com/AgentWorkforce/cloud/pull/7451), pinned to
`f344172fd4d86084a97160664c9d1d377e5529dd`.

`open_shared_sessions` advertises `ui://agent-relay/shared-sessions-v3.html`.
`resources/list` also lists `ui://agent-relay/shared-sessions-v2.html` as a
deprecated compatibility alias. Reading either URI returns the current HTML,
with the requested URI echoed. Both are `text/html;profile=mcp-app`, with empty
CSP connection and resource domains. The generated TypeScript string is
imported by the server; runtime resource reads need no filesystem, Cloud
credentials, or remote scripts. Hosts without MCP Apps use the existing text
fallback tools.

The timeline sorts loaded transcript events, filters by kind, and identifies
the selected excerpt. Filtering changes only local rendering. Explicit context
attachment remains bounded and cited. Transcript content and titles are
untrusted text. The SDLC tab shows only the verified session and explicitly
reports **Relationship coverage unavailable**. This does not establish that a
session has no parent or children. Source-scoped identity and relationship
vocabulary match the dashboard contract; no edges are inferred from text,
titles, timestamps, or repository names.

The Relay Events OAuth endpoint serves the existing Cloud inbox app at
`ui://agent-relay/inbox-v1`. `relay_inbox` and `relay_inbox_tab` are entrypoints;
`relay_inbox_refresh` and `relay_inbox_conversation` are app-only reads. Opening
the inbox can create the connection's approved participant on first use, so
its tool annotations and descriptions disclose that effect. The history app
only mentions the inbox; it never invokes it automatically.

The inbox adapter refreshes and queries the authenticated participant's durable
DM log, grouped by sender and receiving identity, and reads replies through the
existing Relay messaging service when `relay:mcp` is granted. Reads keep grant,
workspace, named-chat, and protected wake-session fences. A failed refresh is
shown as saved data. Self-host currently has no configurable events pause or
sender allowlist: the inbox reports the existing defaults (unpaused, all
senders, message notes enabled). This change adds no settings write surface.

To render history and inbox with one Events connection, explicitly request
`relay:history` in addition to `relay:events`. History remains opt-in: omitted
scope and the ordinary Events consent do not grant it. Existing grants must
be reauthorized to add it. All resource methods pass through the endpoint's
normal authentication; HTML resources themselves contain no workspace data.
Transcript tools continue to enforce the caller's workspace and fail closed
on unattested, forged, or incomplete upstream reads.

## Rebuilding and checking

`mcp-apps/src` contains the pinned Cloud UI and contracts; `mcp-apps/tests`
contains its fixture-host Chromium scenarios and pure contract tests.
`mcp-apps/cloud-source.json` records upstream source checksums, local source
checksums, the source SHA, HTML checksum, and the small adapter differences.
The inbox HTML is copied unchanged from the same source SHA.

```sh
npm ci
npm run mcp-apps:build
npm run mcp-apps:check
npm run mcp-apps:typecheck
npm run mcp-apps:test
npm run typecheck
npm test
npm run build
```

Install Playwright Chromium before the browser suite. On worker nodes, keep
`PLAYWRIGHT_BROWSERS_PATH`, `TMPDIR`, npm caches, and any screenshots on the
external drive. `RELAY_APP_SCREENSHOT_DIRECTORY` optionally captures fixture
screenshots there. The ordinary Node suite also verifies generated drift,
checksums, the strict 64 KiB packaging budget, pure UI contracts, resource and
tool metadata, inbox rendering, and authenticated protocol behavior. There is
no repository lint command; use the TypeScript checks and `git diff --check`.
Fixture-host tests verify protocol and rendering behavior, not a live T3 Code
or ChatGPT integration.

## Paired graph follow-up

If the Cloud SDLC backend adds catalog relationships or correlated replay tool
IDs, port its bounded, exact-session attested contracts and response validation
to relay-control before drawing graph edges. Update the UI pin and generated
artifact, and test scope refusal and incomplete coverage on both backends.
Unsupported backends must continue to report unavailable relationship coverage.
