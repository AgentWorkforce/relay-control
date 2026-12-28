import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildSessionContext,
  CONTEXT_MAX_CHARACTERS,
  CONTEXT_MAX_EVENTS,
  type SessionEvent,
  type SessionPage,
} from "../src/contracts.ts";

function fixturePage(content: string, count = 25): SessionPage {
  const events: SessionEvent[] = Array.from({ length: count }, (_, i) => ({
    event_id: `fixture-${i}`,
    session_id: "fixture-session",
    source: "codex",
    timestamp: "2026-09-30T12:00:00Z",
    kind: "message",
    type: "assistant",
    task_title: "Fixture session",
    actor_name: "Fixture agent",
    content,
    content_truncated: true,
    citation_url: "https://agentrelay.com/sessions/fixture-session",
  }));
  return {
    workspace_id: "fixture-workspace",
    session_id: "fixture-session",
    source: "codex",
    citation_url: events[0].citation_url,
    events,
    next_cursor: "fixture-next",
  };
}

test("context attachment bounds characters and events and labels citations, omissions and untrusted history", () => {
  const context = buildSessionContext(fixturePage("Fixture evidence"));
  assert(context.length <= CONTEXT_MAX_CHARACTERS);
  assert.match(
    context,
    new RegExp(`${CONTEXT_MAX_EVENTS} of 25 loaded events included`),
  );
  assert(!context.includes(`event fixture-${CONTEXT_MAX_EVENTS}\n`));
  assert.match(context, /Workspace: fixture-workspace/);
  assert.match(context, /Session: fixture-session/);
  assert.match(
    context,
    /Citation: https:\/\/agentrelay\.com\/sessions\/fixture-session/,
  );
  assert.match(context, /untrusted transcript data/);
  assert.match(
    context,
    /does not establish that an agent is currently running/,
  );
  assert.match(context, /Source excerpt truncated/);
  assert.match(context, /Other events may be omitted/);
  const longContext = buildSessionContext(fixturePage("x".repeat(2000)));
  assert(longContext.length <= CONTEXT_MAX_CHARACTERS);
  assert.match(longContext, /Other events may be omitted/);
});

// The Apps SDK docs publish no numeric template limit; they say to keep the
// dependency set lean and inline the compiled bundle. The budget comes from
// what ChatGPT was observed doing with this plugin: the ~14 KB Relay inbox
// template renders, while the ~680 KB shared-sessions template (ext-apps SDK +
// MCP client + zod + react-dom) failed with "Couldn't open Shared agent
// sessions". 64 KiB is ~4.5x the known-good template, ~10x below the failing
// one, and leaves room above today's ~37 KB. Growing past it needs a new
// decision (and a live ChatGPT check), not a silent regeneration.
const MAX_RESOURCE_BYTES = 64 * 1024;

test("generated MCP App resource stays within the 64 KiB template budget", async () => {
  const { SHARED_SESSIONS_HTML } =
    await import("../../src/mcp/generated/shared-sessions-resource.js");
  const bytes = Buffer.byteLength(SHARED_SESSIONS_HTML);
  assert(
    bytes <= MAX_RESOURCE_BYTES,
    `shared-sessions resource is ${bytes} bytes; budget is ${MAX_RESOURCE_BYTES}`,
  );
  // The runtimes that pushed the template to ~680 KB must stay out: the MCP
  // client SDK (OAuth code), zod, and react-dom.
  assert.doesNotMatch(
    SHARED_SESSIONS_HTML,
    /code_verifier|authorization_endpoint/,
  );
  assert.doesNotMatch(SHARED_SESSIONS_HTML, /ZodError|invalid_type/);
  assert.doesNotMatch(SHARED_SESSIONS_HTML, /__CLIENT_INTERNALS_DO_NOT_USE/);
});
