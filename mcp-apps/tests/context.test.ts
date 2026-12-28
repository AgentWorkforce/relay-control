import assert from "node:assert/strict";
import { test } from "node:test";
import {
  buildSessionContext,
  CONTEXT_MAX_CHARACTERS,
  isUncertainAttachmentFailure,
  type SessionEvent,
  type SessionPage,
} from "../src/contracts";

function page(count: number, content: string): SessionPage {
  return {
    workspace_id: "fixture-workspace",
    session_id: "fixture-session",
    source: "fixture-codex",
    citation_url: "https://example.test/cloud/sessions/fixture-session",
    next_cursor: null,
    events: Array.from(
      { length: count },
      (_, index): SessionEvent => ({
        event_id: `fixture-event-${index}`,
        session_id: "fixture-session",
        source: "fixture-codex",
        timestamp: "2026-09-30T10:00:00Z",
        kind: "message",
        type: "assistant",
        task_title: "Fixture session",
        actor_name: "Fixture agent",
        content,
        content_truncated: false,
        citation_url: "https://example.test/cloud/sessions/fixture-session",
      }),
    ),
  };
}

test("context preserves cited identity and disclosure when character budget cuts an event", () => {
  const result = buildSessionContext(page(20, "fixture evidence ".repeat(400)));
  assert.ok(result.length <= CONTEXT_MAX_CHARACTERS);
  assert.match(result, /Workspace: fixture-workspace/);
  assert.match(result, /Session: fixture-session/);
  assert.match(result, /Source: fixture-codex/);
  assert.match(
    result,
    /Citation: https:\/\/example.test\/cloud\/sessions\/fixture-session/,
  );
  assert.match(
    result,
    /Context truncated to character budget; final event may be incomplete/,
  );
  assert.match(result, /\d+ of 20 loaded events included\./);
  assert.match(result, /Loaded events omitted/);
  assert.match(result, /untrusted transcript data/);
});

test("context stops at twenty events and states actual included and loaded counts", () => {
  const result = buildSessionContext(page(30, "Fixture evidence"));
  assert.match(result, /20 of 30 loaded events included\./);
  assert.match(result, /fixture-event-19\n/);
  assert.doesNotMatch(result, /fixture-event-20\n/);
  assert.match(result, /Loaded events omitted/);
  assert.doesNotMatch(result, /Context truncated to character budget/);
});

test("short context includes complete counts and marks source truncation", () => {
  const input = page(1, "Fixture evidence");
  input.events[0].content_truncated = true;
  const result = buildSessionContext(input);
  assert.match(result, /1 of 1 loaded events included\./);
  assert.match(result, /Source excerpt truncated/);
  assert.doesNotMatch(result, /Loaded events omitted/);
});

test("empty context and overlong identity cannot silently lose citations or counts", () => {
  assert.match(
    buildSessionContext(page(0, "")),
    /0 of 0 loaded events included\./,
  );
  const input = page(1, "Fixture evidence");
  input.citation_url += "x".repeat(CONTEXT_MAX_CHARACTERS);
  assert.throws(() => buildSessionContext(input), /source identity exceeds/);
});

test("timeouts, closed connections, and local transport errors leave attachment uncertain", () => {
  assert.equal(isUncertainAttachmentFailure({ code: -32001 }), true);
  assert.equal(isUncertainAttachmentFailure({ code: -32000 }), true);
  assert.equal(
    isUncertainAttachmentFailure(new Error("Transport closed")),
    true,
  );
  assert.equal(isUncertainAttachmentFailure({ code: -32603 }), false);
  assert.equal(isUncertainAttachmentFailure({ code: -32601 }), false);
});

test("selected late evidence spends event and character budgets before older loaded events", () => {
  const input = page(100, "Old evidence ".repeat(2000));
  input.events[75].content = "Chosen late evidence: retry decision.";
  const result = buildSessionContext(input, input.events[75]);
  assert.ok(result.length <= CONTEXT_MAX_CHARACTERS);
  assert.match(result, /Chosen late evidence: retry decision/);
  assert.match(result, /Selected evidence prioritized first/);
  assert.ok(
    result.indexOf("event fixture-event-75") <
      result.indexOf("event fixture-event-74"),
  );
  assert.doesNotMatch(result, /event fixture-event-0\n/);
  assert.match(result, /Context truncated to character budget/);
  const short = page(100, "Short evidence");
  const bounded = buildSessionContext(short, short.events[75]);
  assert.match(bounded, /20 of 100 loaded events included/);
  assert.match(bounded, /event fixture-event-75\n/);
});

test("selected search excerpt is preserved and disclosed before its transcript page loads", () => {
  const input = page(25, "Older evidence");
  const selected = {
    ...input.events[0],
    event_id: "late-event",
    content: "Selected search evidence",
  };
  const result = buildSessionContext(input, selected);
  assert.match(result, /Selected search evidence/);
  assert.match(result, /19 of 25 loaded events included/);
  assert.match(
    result,
    /Selected search excerpt included; its transcript event is not loaded yet/,
  );
  assert.throws(
    () => buildSessionContext(input, { ...selected, session_id: "foreign" }),
    /scope could not be verified/,
  );
});

test("maximum-length event identifiers fit without duplicating identity in disclosures", () => {
  const input = page(1, "Chosen evidence");
  input.events[0].event_id = "e".repeat(1024);
  const result = buildSessionContext(input, input.events[0]);
  assert.ok(result.length <= CONTEXT_MAX_CHARACTERS);
  assert.ok(result.includes(`event ${input.events[0].event_id}\n`));
  assert.match(result, /Selected evidence prioritized first/);
});
