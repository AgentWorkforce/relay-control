# Self-hosted MCP Apps

The shared-sessions MCP facade serves the same inline history app as
[Cloud #7459](https://github.com/AgentWorkforce/cloud/pull/7459), pinned to
`800faa365a5c4b8afb4872e49633bcab4e9d1df3`.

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
untrusted text. The SDLC tab renders the authorized catalog lineage, including ancestors and descendants with delegated, continuation, fork, resume, materialized_local and unknown relationships. It labels complete, partial and unavailable coverage. A complete empty graph means no relationships were recorded in the verified catalog; unavailable does not establish that a session has no parent or children. Source-scoped identity and relationship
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

## Authorized SDLC lineage

`get_shared_session` and `get_shared_session_context` accept optional `include_lineage` (default false). It adds `{coverage, nodes, relationships}`. Nodes carry `{source, session_id}`. Relationships carry `{relationship_id, source, parent_session_id, child_session_id, relationship, spawned_at, evidence_kind, evidence_ref, tool_use_id}`. Transcript events always carry nullable `tool_use_id`.

The App requests the graph only during initial inspection, retaining it while more transcript pages load. Each endpoint needs an exact source/session transcript probe and a workspace/source/session-matching catalog, through the caller's authenticated reader. Both endpoints must pass before an edge or its evidence is released. Denial, missing/foreign attestation, privacy fences and unsupported backends fail closed. Unknown source and unavailable root return explicit unavailable coverage with empty arrays. The selected per-person reader now selects `/catalog` on the same backend; it never falls back to another backend after selection. OAuth scope, wake-session and workspace admission remain enforced.

Traversal is capped at 20 sessions, 100 edges, concurrency four, and eight seconds of scheduling, with eight-second content-read timeouts and a 2 MiB streaming response cap before JSON parsing. Oversized streams are cancelled on both MCP reader paths; ignored JSON fields count toward the cap. Token issuance keeps its existing timeout; this is not an eight-second overall tool deadline. Initial root authorization is deliberately repeated by the recent replay probe. Logs report aggregate reasons/duration without IDs; identity mismatches use warning level. Coverage discloses one bit of incompleteness when an authorized catalog names an unreadable endpoint: the graph becomes partial. Hidden IDs, edge evidence and counts are never returned to the caller.

Replay metadata is optional enrichment. Native camel/snake/call aliases must identify one ID; supported nested/wrapped metadata must also be unique. Malformed optional alias values do not invalidate transcript pages. Conflicting, unresolved or depth-overflow metadata returns null, never the first match. Catalog evidence can correlate only to the exact parent event in the latest 50 events (`maxContent=100`); an unrecorded/out-of-window ID stays null. No inference from titles, timings or tool names. The legacy Cloud dashboard first-match decoder differs intentionally; MCP uses the stricter unique rule.

This is the paired runtime change for Cloud #7459. Neither PR establishes a live ChatGPT/T3 Code rendering or production deployment.
