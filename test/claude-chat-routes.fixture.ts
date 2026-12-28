import assert from "node:assert/strict";
import type test from "node:test";
import { ClaudeChatRoutes } from "../src/messaging/claude-chat-routes.js";
import { ClaudeChatDeliveryAttempts } from "../src/messaging/claude-chat-delivery-attempts.js";
import { deliveryFixture } from "./claude-chat-delivery-attempts.fixture.js";

export async function routesFixture(t: test.TestContext, postgresUrl?: string) {
  const f = await deliveryFixture(t, postgresUrl);
  await f.database.query(`UPDATE mcp_oauth_clients SET redirect_uris=ARRAY['https://claude.ai/api/mcp/auth_callback']
    WHERE client_id=(SELECT client_id FROM mcp_oauth_grants WHERE id=$1)`, [f.owner.grantId]);
  let personal = true;
  const owner = { userId: f.owner.userId, workspaceId: f.owner.workspaceId };
  const routes = new ClaudeChatRoutes({ database: f.database, authorizePerson: async (_tx, o) => {
    if (!personal || o.userId !== owner.userId || o.workspaceId !== owner.workspaceId) throw new Error("Personal authentication refused");
  } });
  const target = (await routes.targets(owner))[0]!;
  assert.ok(target);
  const native = { identityId: target.identity_id, nativeOrganizationId: f.scope.nativeOrganizationId, nativeSessionId: f.scope.nativeSessionId };
  const attempts = new ClaudeChatDeliveryAttempts({ database: f.database, now: f.clock, authorize: (tx, scope) => routes.authorize(tx, scope) });
  return { ...f, controlOwner: f.owner, owner, routes, target, native, attempts, revokePersonal: () => { personal = false; } };
}

