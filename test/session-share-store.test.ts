import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { decryptSecret } from "../src/crypto.js";
import { migrate } from "../src/migrations.js";
import { SessionShareService } from "../src/sessions/share-service.js";
import { SessionShareStore, ShareOwnerGone, ShareSessionErased, shareStatus, shareTokenHash } from "../src/sessions/share-store.js";
import { ControlPlaneStore } from "../src/store.js";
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
    ownerWorkspaceId: ownerWorkspace, sessionId: "one-session", source: "codex", expiresInDays: 7, preview: false });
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
  await store.removeReceived(created.share.id, recipient, recipientWorkspace);
  await db.query("DELETE FROM organization_memberships WHERE organization_id=$1 AND user_id=$2", [recipientOrg, recipient]);
  assert.equal(await store.claim(created.share, recipientIdentity), null,
    "a claim cannot recreate a receipt after the recipient leaves");
  assert.equal((await store.listReceived(recipient, recipientWorkspace, 25)).length, 0);
  await db.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'member')",
    [recipientOrg, recipient]);
  assert.ok(await store.claim(created.share, recipientIdentity));
  assert.equal((await store.listReceived(recipient, recipientWorkspace, 25)).length, 1);
  assert.equal((await store.listCreated(owner, ownerWorkspace, "one-session", 25)).length, 1);
  assert.equal((await store.listCreated(owner, ownerWorkspace, "another-session", 25)).length, 0);
  const membership = await db.query("SELECT 1 FROM organization_memberships WHERE organization_id=$1 AND user_id=$2", [ownerOrg, recipient]);
  assert.equal(membership.rows.length, 0);

  await store.markOpened(created.share.id, recipient, recipientWorkspace);
  await store.markOpened(created.share.id, recipient, recipientWorkspace);
  assert.equal((await store.opens(created.share.id)).openCount, 1);
  const keyring = { active: { id: "test", key: Buffer.alloc(32, 7) } };
  const plane = new ControlPlaneStore(db, keyring);
  const service = new SessionShareService({ store: plane, keyring, dashboardUrl: "https://example.test",
    check: { async verify(identity) { return { outcome: "owned_live_readable" as const, attested: identity }; },
      async events() { throw Error("not used"); } } });
  Object.assign(service.rows, { opens: async () => { throw Error("post-insert opens query"); },
    savedBy: async () => { throw Error("post-insert recipients query"); } });
  const withUrl = await service.create({ userId: owner, organizationId: ownerOrg, workspaceId: ownerWorkspace },
    { sessionId: "second-session", source: "codex", expiresInDays: 7, preview: false });
  assert.match(withUrl.url, /\/cloud\/shared\/[A-Za-z0-9_-]{43}$/);
  assert.equal(withUrl.share.openCount, 0);
  assert.deepEqual(withUrl.share.savedBy, []);
  const raceService = new SessionShareService({ store: plane, keyring, dashboardUrl: "https://example.test",
    check: { async verify(identity) {
      await store.removeReceived(created.share.id, recipient, recipientWorkspace);
      return { outcome: "owned_live_readable" as const, attested: identity };
    }, async events() { throw Error("not used"); } } });
  await assert.rejects(raceService.detail(created.share.id, recipient, recipientWorkspace),
    (error: unknown) => !!error && typeof error === "object" && (error as { status?: number }).status === 404,
    "detail refuses a receipt removed while the owner proof is pending");
  assert.ok(await store.claim(created.share, recipientIdentity));
  await store.revoke(created.share.id, owner, ownerWorkspace);
  assert.equal(shareStatus((await store.findByToken(created.token))!), "revoked");
  assert.equal(await store.claim(created.share, { ...recipientIdentity, workspaceId: ownerWorkspace }), null);
  await store.removeReceived(created.share.id, recipient, recipientWorkspace);
  assert.equal((await store.listReceived(recipient, recipientWorkspace, 25)).length, 0);
  assert.equal((await store.opens(created.share.id)).openCount, 1, "removing a saved share retains its real open");
  await db.query(`INSERT INTO session_erasures
    (organization_id,workspace_id,source,session_id,request_id,actor_kind,actor_id,completed_at)
    VALUES ($1,$2,'codex','one-session',$3,'user',$4,now())`,
    [ownerOrg, ownerWorkspace, randomUUID(), owner]);
  await assert.rejects(store.create({ ownerUserId: owner, ownerOrganizationId: ownerOrg,
    ownerWorkspaceId: ownerWorkspace, sessionId: "one-session", source: "codex", expiresInDays: 7, preview: false }), ShareSessionErased,
  "a completed erase cannot be followed by a new share row");
  await assert.rejects(service.create({ userId: owner, organizationId: ownerOrg, workspaceId: ownerWorkspace },
    { sessionId: "one-session", source: "codex", expiresInDays: 7, preview: false }),
  (error: unknown) => !!error && typeof error === "object" &&
    (error as { status?: number; code?: string }).status === 404 &&
    (error as { code?: string }).code === "not_found",
  "an erased session is a neutral not-found refusal");
  await db.query(`INSERT INTO session_erasures
    (organization_id,workspace_id,source,session_id,request_id,actor_kind,actor_id)
    VALUES ($1,$2,'codex','pending-session',$3,'user',$4)`,
    [ownerOrg, ownerWorkspace, randomUUID(), owner]);
  assert.ok(await store.create({ ownerUserId: owner, ownerOrganizationId: ownerOrg,
    ownerWorkspaceId: ownerWorkspace, sessionId: "pending-session", source: "codex", expiresInDays: 7, preview: false }),
  "an incomplete erase attempt does not block sharing");
  await db.query("DELETE FROM organization_memberships WHERE organization_id=$1 AND user_id=$2", [ownerOrg, owner]);
  await assert.rejects(store.create({ ownerUserId: owner, ownerOrganizationId: ownerOrg,
    ownerWorkspaceId: ownerWorkspace, sessionId: "second-session", source: "codex", expiresInDays: 7, preview: false }), ShareOwnerGone,
  "the insert refuses an owner who departed after the proof read");
});

test("share lists batch page metadata, cap savedBy, and retain microsecond cursor order", async t => {
  const db = new PGliteDatabase(); t.after(() => db.close()); await migrate(db);
  const owner = randomUUID(), recipient = randomUUID(), ownerOrg = randomUUID(), readerOrg = randomUUID();
  const ownerWs = randomUUID(), readerWs = randomUUID();
  await db.query("INSERT INTO users(id,email,name) VALUES ($1,'owner@example.test','Owner'),($2,'reader@example.test','Reader')", [owner, recipient]);
  await db.query("INSERT INTO organizations(id,name) VALUES ($1,'Owner org'),($2,'Reader org')", [ownerOrg, readerOrg]);
  await db.query(`INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
    VALUES ($1,$2,'Owner workspace','rc-owner','ciphertext'),($3,$4,'Reader workspace','rc-reader','ciphertext')`,
    [ownerWs, ownerOrg, readerWs, readerOrg]);
  await db.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'member'),($3,$4,'member')",
    [ownerOrg, owner, readerOrg, recipient]);
  const rows = new SessionShareStore(db);
  const created = [];
  for (let index = 0; index < 101; index++) {
    const share = await rows.create({ ownerUserId: owner, ownerOrganizationId: ownerOrg, ownerWorkspaceId: ownerWs,
      sessionId: `session-${index}`, source: "codex", expiresInDays: 7, preview: false });
    created.push(share.share);
    await rows.claim(share.share, { userId: recipient, organizationId: readerOrg, workspaceId: readerWs });
  }
  const instant = new Date(Date.now() + 3_600_000).toISOString().slice(0, 19);
  for (let index = 0; index < 3; index++) {
    await db.query("UPDATE session_shares SET created_at=$2::timestamptz,expires_at=$2::timestamptz+interval '1 day' WHERE id=$1",
      [created[index]!.id, `${instant}.12345${index}Z`]);
    await db.query("UPDATE session_share_receipts SET saved_at=$2::timestamptz WHERE share_id=$1",
      [created[index]!.id, `${instant}.12345${index}Z`]);
  }
  const keyring = { active: { id: "test", key: Buffer.alloc(32, 4) } };
  const service = new SessionShareService({ store: new ControlPlaneStore(db, keyring),
    check: { async verify() { return { outcome: "unavailable" as const }; },
      async events() { throw Error("not used"); } }, keyring, dashboardUrl: "https://example.test" });
  const originalQuery = db.query.bind(db);
  let queryCount = 0;
  (db as any).query = async (...args: unknown[]) => { queryCount++; return originalQuery(...args as [string, unknown[]]); };
  try {
    const page = await service.listCreated(owner, ownerWs, undefined, 100);
    assert.equal(page.shares.length, 100);
    assert.ok(queryCount <= 3, `created page used ${queryCount} queries`);
    queryCount = 0;
    const received = await service.listReceived(recipient, readerWs, 100);
    assert.equal(received.shares.length, 100);
    assert.ok(queryCount <= 2, `received page used ${queryCount} queries`);
  } finally { (db as any).query = originalQuery; }
  let cursor: string | null = null;
  for (const expected of [created[2]!.id, created[1]!.id, created[0]!.id]) {
    const page = await service.listCreated(owner, ownerWs, undefined, 1, cursor);
    assert.equal(page.shares[0]?.id, expected, "microseconds and ID determine the next row");
    cursor = page.nextCursor;
  }
  assert.match((JSON.parse(decryptSecret(cursor!, keyring)) as { at: string }).at, /\.12345(?:0)?\+00/);
  cursor = null;
  for (const expected of [created[2]!.id, created[1]!.id, created[0]!.id]) {
    const page = await service.listReceived(recipient, readerWs, 1, cursor);
    assert.equal(page.shares[0]?.id, expected);
    cursor = page.nextCursor;
  }
  for (let index = 0; index < 101; index++) {
    const userId = randomUUID();
    await db.query("INSERT INTO users(id,email,name) VALUES ($1,$2,'Saved reader')", [userId, `saved-${index}@example.test`]);
    await db.query(`INSERT INTO session_share_receipts
      (share_id,recipient_user_id,recipient_organization_id,recipient_workspace_id)
      VALUES ($1,$2,$3,$4)`, [created[0]!.id, userId, readerOrg, readerWs]);
  }
  const single = await service.listCreated(owner, ownerWs, "session-0", 1);
  assert.equal((single.shares[0]?.savedBy as unknown[]).length, 100);
});
