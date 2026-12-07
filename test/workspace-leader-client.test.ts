import assert from "node:assert/strict";
import test from "node:test";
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
