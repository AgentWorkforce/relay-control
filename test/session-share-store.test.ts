import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { migrate } from "../src/migrations.js";
import { SessionShareStore, ShareOwnerGone, shareStatus, shareTokenHash } from "../src/sessions/share-store.js";
import { PGliteDatabase } from "./support/harness.js";

test("a single-session share stores only a token hash and a cross-org claim cannot widen membership", async t => {
  const db = new PGliteDatabase();
  t.after(() => db.close());
  await migrate(db);
  const owner = randomUUID(), recipient = randomUUID();
  const ownerOrg = randomUUID(), recipientOrg = randomUUID();
  const ownerWorkspace = randomUUID(), recipientWorkspace = randomUUID();
  await db.query(`INSERT INTO users(id,email,name) VALUES ($1,'owner@example.test','Owner'),($2,'recipient@example.test','Recipient')`, [owner, recipient]);
  await db.query(`INSERT INTO organizations(id,name) VALUES ($1,'Owner org'),($2,'Recipient org')`, [ownerOrg, recipientOrg]);
  await db.query(`INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
    VALUES ($1,$2,'Owner workspace','rc-owner','ciphertext'),($3,$4,'Recipient workspace','rc-recipient','ciphertext')`,
    [ownerWorkspace, ownerOrg, recipientWorkspace, recipientOrg]);
  await db.query(`INSERT INTO organization_memberships(organization_id,user_id,role)
    VALUES ($1,$2,'member'),($3,$4,'member')`, [ownerOrg, owner, recipientOrg, recipient]);

  const store = new SessionShareStore(db);
  const created = await store.create({ ownerUserId: owner, ownerOrganizationId: ownerOrg,
    ownerWorkspaceId: ownerWorkspace, sessionId: "one-session", source: "codex", expiresInDays: 7 });
  assert.match(created.token, /^[A-Za-z0-9_-]{43}$/);
  const persisted = await db.query<{ token_hash: string }>("SELECT token_hash FROM session_shares WHERE id=$1", [created.share.id]);
  assert.equal(persisted.rows[0]?.token_hash, shareTokenHash(created.token));
  assert.ok(!JSON.stringify(persisted.rows).includes(created.token));
  assert.equal((await store.findByToken(created.token))?.session_id, "one-session");
  assert.equal(await store.findByToken("not-a-token"), null);

  const recipientIdentity = { userId: recipient, organizationId: recipientOrg, workspaceId: recipientWorkspace };
  const first = await store.claim(created.share, recipientIdentity);
  const second = await store.claim(created.share, recipientIdentity);
  assert.equal(first?.saved_at.toISOString(), second?.saved_at.toISOString());
  assert.equal((await store.listReceived(recipient, recipientWorkspace, 25)).length, 1);
  assert.equal((await store.listCreated(owner, ownerWorkspace, "one-session", 25)).length, 1);
  assert.equal((await store.listCreated(owner, ownerWorkspace, "another-session", 25)).length, 0);
  const membership = await db.query("SELECT 1 FROM organization_memberships WHERE organization_id=$1 AND user_id=$2", [ownerOrg, recipient]);
  assert.equal(membership.rows.length, 0);

  await store.markOpened(created.share.id, recipient, recipientWorkspace);
  await store.markOpened(created.share.id, recipient, recipientWorkspace);
  assert.equal((await store.opens(created.share.id)).openCount, 1);
  await store.revoke(created.share.id, owner, ownerWorkspace);
  assert.equal(shareStatus((await store.findByToken(created.token))!), "revoked");
  assert.equal(await store.claim(created.share, { ...recipientIdentity, workspaceId: ownerWorkspace }), null);
  await store.removeReceived(created.share.id, recipient, recipientWorkspace);
  assert.equal((await store.listReceived(recipient, recipientWorkspace, 25)).length, 0);
  assert.equal((await store.opens(created.share.id)).openCount, 1, "removing a saved share retains its real open");
  await db.query("DELETE FROM organization_memberships WHERE organization_id=$1 AND user_id=$2", [ownerOrg, owner]);
  await assert.rejects(store.create({ ownerUserId: owner, ownerOrganizationId: ownerOrg,
    ownerWorkspaceId: ownerWorkspace, sessionId: "one-session", source: "codex", expiresInDays: 7 }), ShareOwnerGone,
  "the insert refuses an owner who departed after the proof read");
});
