import assert from "node:assert/strict";
import test from "node:test";
import { relayFailure } from "../src/mcp/relay-participants.js";
import { createRelaycastClient, RelaycastCallError, WorkspaceLeaderIdentityMismatchError } from "../src/messaging/relaycast.js";

test("self membership client distinguishes definitive refusals, invalid receipts and identity mismatches", async () => {
  for (const action of ["add", "remove"] as const) {
    for (const status of [403, 404]) {
      const client = createRelaycastClient({ internalOrigin: "https://cast.test", fetchImpl: async () =>
        Response.json({ ok: false, error: { code: "forbidden" } }, { status }) });
      await assert.rejects(client.changeOwnWorkspaceLeader("CALLER_TOKEN", action, "ag_self"), error =>
        error instanceof RelaycastCallError && error.operation === "workspace_leader_self" && error.status === status && !error.outcomeUnknown);
    }
    const mismatched = createRelaycastClient({ internalOrigin: "https://cast.test", fetchImpl: async () =>
      Response.json({ ok: true, data: { agent_id: "SECRET_ECHOED_ID", agent_name: "caller", action, no_op: false, timestamp: "2026-12-07T00:00:00Z" } }) });
    await assert.rejects(mismatched.changeOwnWorkspaceLeader("CALLER_TOKEN", action, "ag_self"), error =>
      error instanceof WorkspaceLeaderIdentityMismatchError && error.operation === "workspace_leader_self" && error.body === "" && error.outcomeUnknown);
    const invalid = createRelaycastClient({ internalOrigin: "https://cast.test", fetchImpl: async () => Response.json({ ok: true, data: {} }) });
    await assert.rejects(invalid.changeOwnWorkspaceLeader("CALLER_TOKEN", action, "ag_self"), error =>
      error instanceof RelaycastCallError && error.operation === "workspace_leader_self" && error.outcomeUnknown);
  }
});


test("rate-limited leader writes preserve numeric backoff without unknown-outcome or permanent-refusal guidance", async () => {
  for (const action of ["add", "remove"] as const) {
    const client = createRelaycastClient({ internalOrigin: "https://cast.test", fetchImpl: async () =>
      Response.json({ ok: false, error: { code: "rate_limited" } }, { status: 429, headers: { "Retry-After": "7" } }) });
    try {
      await client.changeOwnWorkspaceLeader("CALLER_TOKEN", action, "ag_self");
      assert.fail("expected refusal");
    } catch (error) {
      assert.ok(error instanceof RelaycastCallError);
      assert.equal(error.retryAfterSeconds, 7);
      const message = relayFailure(error, "leadership").content[0]!.text;
      assert.match(message, /rate limited.*Nothing changed.*Wait.*repeat/);
      assert.match(message, /wait 7s/);
      assert.doesNotMatch(message, /Do not retry|outcome may be unknown/);
    }
  }
});


test("rate-limit backoff survives an unreadable response body on both leader writes", async () => {
  for (const action of ["add", "remove"] as const) {
    const response = new Response(null, { status: 429, headers: { "Retry-After": "7" } });
    response.text = async () => { throw new TypeError("unreadable body"); };
    const client = createRelaycastClient({ internalOrigin: "https://cast.test", fetchImpl: async () => response });
    await assert.rejects(client.changeOwnWorkspaceLeader("CALLER_TOKEN", action, "ag_self"), error => {
      assert.ok(error instanceof RelaycastCallError);
      assert.equal(error.retryAfterSeconds, 7);
      assert.equal(error.outcomeUnknown, false);
      assert.match(relayFailure(error, "leadership").content[0]!.text, /rate limited.*wait 7s/);
      return true;
    });
  }
});


test("an uncertain 429 never claims a definite no-change outcome", () => {
  const error = new RelaycastCallError(429, "", true, 7);
  error.operation = "workspace_leader_self";
  const message = relayFailure(error, "leadership").content[0]!.text;
  assert.match(message, /outcome may be unknown.*safe to repeat/);
  assert.doesNotMatch(message, /Nothing changed|was rate limited/);
});
