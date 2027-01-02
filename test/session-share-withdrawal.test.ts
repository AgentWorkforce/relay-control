import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { migrate } from "../src/migrations.js";
import type { SessionShareCheck } from "../src/sessions/share-check.js";
import { SessionShareService, ShareError } from "../src/sessions/share-service.js";
import { ControlPlaneStore } from "../src/store.js";
import { PGliteDatabase } from "./support/harness.js";

async function fixture(t: test.TestContext) {
  const db = new PGliteDatabase();
  t.after(() => db.close());
  await migrate(db);
  const owner = randomUUID(), recipient = randomUUID(), org = randomUUID(), workspace = randomUUID();
  await db.query("INSERT INTO users(id,email,name) VALUES ($1,'owner@example.test','Owner'),($2,'recipient@example.test','Recipient')",
    [owner, recipient]);
  await db.query("INSERT INTO organizations(id,name) VALUES ($1,'Org')", [org]);
  await db.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'member'),($1,$3,'member')",
    [org, owner, recipient]);
  await db.query("INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext) VALUES ($1,$2,'Workspace','relay','cipher')",
    [workspace, org]);
  const keyring = { active: { id: "test", key: Buffer.alloc(32, 7) } };
  const store = new ControlPlaneStore(db, keyring);
  let proof: "eligible" | "not_found" | "withdrawn" | "unavailable" = "eligible";
  let pageReason: "not_found" | "withdrawn" | null = null;
  let proofCalls = 0, pageCalls = 0;
  const check: SessionShareCheck = {
    async verify(identity) {
      proofCalls++;
      if (proof === "unavailable") return { outcome: "unavailable" };
      return proof === "eligible" ? { outcome: "owned_live_readable", attested: identity }
        : { outcome: "refused", reason: proof };
    },
    async events(identity) {
      pageCalls++;
      return { attested: identity, data: { sessionId: identity.sessionId, source: identity.source,
        eligible: false, reason: pageReason } };
    },
  };
  const service = new SessionShareService({ store, check, keyring, dashboardUrl: "https://control.test" });
  const ownerContext = { userId: owner, organizationId: org, workspaceId: workspace };
  const readerContext = { userId: recipient, organizationId: org, workspaceId: workspace };
  const created = await service.create(ownerContext, { sessionId: "session-one", source: "codex", expiresInDays: 7, preview: false });
  const shareId = created.share.id as string, token = created.url.split("/").at(-1)!;
  await service.claim(token, readerContext);
  return { service, shareId, token, ownerContext, readerContext,
    setProof(value: typeof proof) { proof = value; },
    setPageReason(value: typeof pageReason) { pageReason = value; },
    proofCalls: () => proofCalls, pageCalls: () => pageCalls };
}

test("a temporary not_found proof stays recoverable and the public preview remains stored-only", async t => {
  const f = await fixture(t);
  f.setProof("not_found");
  await assert.rejects(f.service.detail(f.shareId, f.readerContext.userId, f.readerContext.workspaceId),
    (error: unknown) => error instanceof ShareError && error.status === 422 && error.code === "share_not_available");
  const beforePreview = f.proofCalls();
  assert.equal((await f.service.preview(f.token)).sharedBy.name, "An Agent Relay user");
  assert.equal(f.proofCalls(), beforePreview, "signed-out preview never asks Pipeline");
  f.setProof("eligible");
  const recovered = await f.service.detail(f.shareId, f.readerContext.userId, f.readerContext.workspaceId);
  assert.equal((recovered.received as { status: string }).status, "active");
});

test("a definite withdrawn proof ends the share and hides the signed-out preview", async t => {
  const f = await fixture(t);
  f.setProof("withdrawn");
  await assert.rejects(f.service.detail(f.shareId, f.readerContext.userId, f.readerContext.workspaceId),
    (error: unknown) => error instanceof ShareError && error.status === 410 && error.code === "share_revoked");
  const beforePreview = f.proofCalls();
  await assert.rejects(f.service.preview(f.token),
    (error: unknown) => error instanceof ShareError && error.status === 404);
  assert.equal(f.proofCalls(), beforePreview, "signed-out preview never asks Pipeline");
});

test("a definite withdrawn transcript page ends the share; an outage does not", async t => {
  const f = await fixture(t);
  f.setProof("unavailable");
  await assert.rejects(f.service.detail(f.shareId, f.readerContext.userId, f.readerContext.workspaceId),
    (error: unknown) => error instanceof ShareError && error.status === 503);
  assert.equal((await f.service.preview(f.token)).sharedBy.name, "An Agent Relay user");
  f.setProof("eligible");
  f.setPageReason("withdrawn");
  await assert.rejects(f.service.events(f.shareId, f.readerContext.userId, f.readerContext.workspaceId, null),
    (error: unknown) => error instanceof ShareError && error.status === 410 && error.code === "share_revoked");
  assert.equal(f.pageCalls(), 1);
  await assert.rejects(f.service.preview(f.token),
    (error: unknown) => error instanceof ShareError && error.status === 404);
});
