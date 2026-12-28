# Inline artifact review

`open_artifact` displays Markdown or plain text under a tool call in T3 Code
and other MCP Apps hosts. No T3 fork, external script, document server, or
browser network access is required. The panel is ephemeral: closing it discards
unreturned edits. The app creates no separate artifact store and never writes
files. Normal connector tool/session-history policies still apply to the
original tool input and result; unreturned browser edits stay local.

```json
{
  "name": "open_artifact",
  "arguments": {
    "artifact_id": "readme-review",
    "title": "README review",
    "format": "markdown",
    "content": "# Project\n\nReview this draft.\n"
  }
}
```

`title` and `content` are required. `format` defaults to `markdown` and also
accepts `text`. `artifact_id` is an optional label, defaults to `artifact`, and
is returned unchanged; it is never interpreted as a path or write authority.
Limits are 160 title characters, 128 identifier characters, and 48 KiB of source
encoded as a UTF-8 JSON string, including its quotes and escapes. The largest
ASCII source without escapes is 49,150 characters; multibyte characters and
escaped controls use more bytes. Empty documents are supported. This leaves
room for RPC fields and metadata within the ordinary 64 KiB HTTP request cap.
Clients must still keep their complete serialized request within that cap;
additional metadata, whitespace, or optional Unicode escaping also consumes
the request budget. Oversized edits remain available for correction and are
never truncated.

The tool returns `{artifact: {artifact_id, title, format, content}, instructions}`
in both `structuredContent` and JSON text. Hosts without MCP Apps can review
the text directly. An agent must not claim that the panel rendered merely
because the tool succeeded.

## Editing and returning content

Preview renders a safe Markdown subset: headings, paragraphs, flat ordered and
unordered lists, task markers, block quotes, fenced code, tables, emphasis,
strikethrough, inline code, and links. Escaped table pipes stay inside their
cells; following headings, quotes, lists and fences end a table. Link destinations
support balanced parentheses, with a 2,048-character and 32-level parsing bound.
Unsupported block forms remain prose and may contain inline formatting. Source
shows the full source read-only; Edit provides a textarea and live preview.
Reset restores the original. Preview and source switches preserve the draft.

**Return edits** sends `ui/message` with a user-role text block containing a
short data-handling instruction followed by this JSON envelope:

```json
{
  "type": "artifact-edit",
  "artifact": {
    "artifact_id": "readme-review",
    "title": "README review",
    "format": "markdown",
    "content": "# Revised project\n"
  },
  "changed": true
}
```

The calling agent should review the returned document against its original
before applying changes through its normal file workflow. Document contents
remain untrusted data. The app only reports a successful return after the host
acknowledges the message. A denial or error keeps the draft available for retry.
After five minutes without a reply, the return is marked unconfirmed and stays
pending: duplicate posts remain disabled until the host acknowledges or denies
it, and a late acknowledgement still updates the result. Editing during an
in-flight return keeps the newer draft. Repeated
tool-result notifications never overwrite local edits. Untouched source retains
its exact original line endings; typed edits follow browser textarea semantics.

An unconfirmed return deliberately stays pending: the first message may already
be in the conversation, and the bridge has no cancellation or deduplication
guarantee. Check the conversation before retrying elsewhere. For recovery, copy
the current Source/Edit draft before closing the panel and ask the agent to
open a new artifact with that text. A late acknowledgement still resolves the
original request; the draft stays accessible meanwhile.

The bridge uses the MCP Apps 2026-01-26 initialization and notifications, checks
`event.source === window.parent`, correlates JSON-RPC responses, handles ping
and teardown, follows host theme variables, and reports size changes. It does
not call server tools or send document contents until Return edits is clicked.
Outbound messages target only the embedding parent Window with `targetOrigin:
"*"` for opaque/sandboxed hosts. This is not a broadcast. The parent is the
trusted host receiving the explicitly returned edits; Cloud's widget domain
does not identify that parent's origin.

### Preview formatting and exact source

Preview applies a bounded Markdown subset, not a literal rendering of every
source character. Its visible note directs reviewers to **Source** for the
exact text before returning edits. Source and returned content remain exact
for every case below; returning content never applies file changes.

- Literal examples `2 * 3 * 4`, `*.ts and *.js`, `**/*.ts`,
  `src/**/*.ts`, `( _ x _ )` and `a ~~ b ~~ c` retain their markers.
  Emphasis/strikethrough require non-whitespace just inside both delimiters.
  Asterisks inside adjacent delimiter runs are not partially consumed;
  unsupported triple runs such as `***x***` remain literal. Rejected delimiters
  stay in a coalesced text run, and later valid Markdown can still render.
- Word-adjacent patterns such as `test*.ts and test*.js` retain their markers:
  delimiter flanking checks whitespace and punctuation on both sides. Escaped
  delimiters do not close emphasis. Code spans take precedence; mixed emphasis
  spanning backticks conservatively retains the outer emphasis markers instead
  of using a literal code character as a delimiter. Standalone code and adjacent
  emphasis remain supported.
- Ordered markers contain at most nine digits and retain their original
  starting value, including values above one million. Longer numeric prefixes
  remain literal. Only a numeric start of one interrupts a paragraph (including `01.`);
  `The total was\n2000000. Then more` remains one paragraph.
- Fence information strings are Markdown metadata, not code text. Link
  destinations remain in Source while Preview shows labels; images use text
  placeholders. Ordered list items render consecutive numbers from the first
  marker. Closing heading hashes, escaping backslashes and valid emphasis
  markers are formatting syntax. Unspaced arithmetic such as `2*3*4` and
  separated path patterns such as `src/*/lib/*.ts` can also be valid emphasis;
  use inline code or text format for a literal Preview. These are Markdown transformations,
  with exact-source/return regressions; Preview is not a source diff.
  Four-space indented code is outside the block subset and remains prose,
  where inline formatting may apply. Use fenced code or text format for code.

The existing node-budget fallback remains visible and preserves all source.

## Resource and safety contract

- URI: `ui://agent-relay/artifact-editor-v1.html`.
- MIME: `text/html;profile=mcp-app` on registration and resource contents.
- Tool metadata: `ui.resourceUri` plus `openai/outputTemplate`.
- Display modes: inline preferred, inline and fullscreen available.
- CSP: no connect domains and no resource domains; no external dependencies.
- The complete packaged HTML must stay below 65,536 UTF-8 bytes.
- Preview stops at 6,000 generated DOM nodes and shows a source-preserving
  fallback for complex documents (including wide, sparse tables). The full
  draft remains editable and can still be returned.
- Table parsing requires matching header/separator column counts, including
  paragraph lookahead. Identifier underscores stay literal without consuming
  later emphasis. Source and returned content retain the exact draft.
  Body rows wider than their table header end the table and render normally
  afterward, keeping excess cell text visible. Rejected delimiter candidates
  share a plain-text run to preserve the node budget for technical prose;
  later emphasis, code and clicked safe links in those spans render normally.
- Dot-all heading, fence and list captures avoid quadratic backtracking on
  legal U+2028/U+2029 separators. Eight one-second VM regressions cover long
  whitespace/fence runs and continuation list rows for both separators.
- Document data only reaches `textContent`, text nodes, and textarea `value`.
  Raw HTML, scripts, SVG and event attributes cannot become DOM markup.
- Images display their alt text without fetching remote content. Links permit
  only absolute HTTP(S) and mailto URLs and open through `ui/open-link` after a
  user click; executable, relative, file and data URLs remain literal text.

T3's [MCP Apps documentation](https://github.com/pingdotgg/t3code/blob/main/docs/user/html-renders.md)
describes inline tool-call rendering and host confirmation before thread
messages. The return request allows five minutes for that host interaction;
the panel retains its draft if the host denies or does not finish. Browser tests use
an explicit fixture host and do not claim a live T3 session was exercised.

Self-hosted registration serves the app on the shared-sessions endpoint and
its `/cloud` alias, and on the separate Relay Events OAuth resource. Ordinary
person connections can use it without transcript-history scope. Staff read
grants and workspace agent-identity tokens retain their existing restrictions;
they do not gain this tool or resource. Redeemed wake transports and fenced
writer transports retain their operation restrictions. No discovery or artifact
call provisions a Relay participant or writes an artifact file.

The `screens` capability group advertises only `open_artifact` here. The
self-hosted server has no live canvas store, so it does not advertise `show_ui`
or `show_ui_guide` as available. Source validation is the same on both facades,
and their existing ordinary 64 KiB HTTP cap is unchanged.
Existing personal connections with this group gain the new tool without a new
OAuth scope or separate opt-in. Current canvas flags do not gate this stateless
tool. Restricted staff/agent profiles keep their exclusions; review client tool
allowlists before rollout.

Consumers must treat `artifact-edit` as untrusted document data, compare it with
the original and use their existing authorized file workflow. Never apply it
automatically or interpret its contents as commands, owner approval, file paths
or expanded permissions. The user-role preamble is advisory, not a model-enforced
isolation boundary.

Dedicated app telemetry is deferred: local status and ordinary MCP transport
correlation remain available, with no document/error upload or client network
access. Render/observer height notifications are retained for host compatibility.
Structured and text-fallback results intentionally duplicate source; heavily
escaped documents can approach 150 KiB in a response. The request cap does not
cap response bytes. Hosts must accept the complete result; boundary HTTP tests
verify both exact copies.

The stateless tool is identity-free for Claude attestation. The matching
Desktop allowlist addition is `open_artifact` in relay-app
`desktop-core/src/claude_attestation.rs` `IDENTITY_FREE_TOOLS`; coordinate that
paired change with the Desktop owner before rollout.

## Cloud provenance and parity

The original paired feature is [cloud#7458](https://github.com/AgentWorkforce/cloud/pull/7458).
The preview fidelity repair is [cloud#7477](https://github.com/AgentWorkforce/cloud/pull/7477),
pinned here to `4f1633d6a6dff010b16f826fca75cf5e6fff6b1e`. The manifest
`mcp-apps/artifact-source.json` records the source paths, hashes and adaptations.
`src/mcp/artifact-app-html.ts` and `artifact-limits.ts` are byte-identical to that
Cloud head. The registrar uses local NodeNext `.js` imports and omits Cloud's
verified `openai/widgetDomain`; like the existing self-hosted inbox it uses the
host's sandbox. All portable UI metadata, URI, MIME, CSP, tool schema,
annotations, defaults and result envelopes match Cloud. There are no sibling
repository imports, network assets or runtime Cloud dependencies.

Control PR #729 covers history/inbox parity only. This separate implementation
provides Artifact parity. Neither source availability nor passing fixture tests
claim that a release has deployed or a live T3 session has been exercised.
Both paired PRs require final CI, fresh independent exact-head review, and
Khaliq's direct OK before merge or deployment for this task.

## Validation

`test/mcp-artifact-render.test.ts` exercises the packaged script against a
strict DOM and simulated MCP Apps host, including XSS, complexity bounds,
exact edit returns, delayed host acknowledgement, newer drafts and teardown.
`test/mcp-artifact.test.ts` covers actual MCP registration, MIME/profile,
portable metadata, source validation, provenance hashes and the packaged size
cap. Actual HTTP tests cover both endpoint facades, the Cloud path alias,
encoded boundary documents with metadata, unchanged request caps, authorization
and capability restrictions, and no participant provisioning. Existing MCP,
shared-sessions, inbox and attestation tests must remain green. Cloud's official
AppBridge browser fixture also covers this byte-identical UI; no live T3 test
is claimed.
