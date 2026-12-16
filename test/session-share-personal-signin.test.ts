import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { hashSecret } from "../src/crypto.js";
import { migrate } from "../src/migrations.js";
import { personalShareSignIn } from "../src/sessions/share-personal-signin.js";
import { ControlPlaneStore } from "../src/store.js";
import { PGliteDatabase } from "./support/harness.js";

test("native refresh keeps the enrollment mark and does not promote an issued device", async t => {
  const db = new PGliteDatabase(); t.after(() => db.close()); await migrate(db);
  const userId = randomUUID(), orgId = randomUUID(), workspaceId = randomUUID(), keyId = randomUUID();
  const accessToken = "sh_at_" + "a".repeat(43), refreshToken = "sh_rt_" + "b".repeat(43);
  await db.query("INSERT INTO users(id,email,name) VALUES ($1,'person@example.test','Person')", [userId]);
  await db.query("INSERT INTO organizations(id,name) VALUES ($1,'Org')", [orgId]);
  await db.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES ($1,$2,'member')", [orgId,userId]);
  await db.query("INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext) VALUES ($1,$2,'Workspace','relay','cipher')",
    [workspaceId,orgId]);
  await db.query(`INSERT INTO workspace_api_tokens
    (id,workspace_id,label,purpose,scopes,token_hash,token_prefix,user_id,expires_at)
    VALUES ($1,$2,'Enrollment','desktop-enrollment',ARRAY[]::text[],$3,'sh_ek_',$4,now()+interval '1 day')`,
    [keyId,workspaceId,hashSecret(randomUUID()),userId]);
  await db.query(`INSERT INTO token_sessions
    (id,token_family_id,user_id,organization_id,workspace_id,scopes,access_token_hash,refresh_token_hash,
     access_token_expires_at,refresh_token_expires_at,provisioned_by_token_id)
    VALUES ($1,$2,$3,$4,$5,ARRAY['cli:auth']::text[],$6,$7,now()+interval '1 day',now()+interval '1 day',$8)`,
    [randomUUID(),randomUUID(),userId,orgId,workspaceId,hashSecret(accessToken),hashSecret(refreshToken),keyId]);
  const store = new ControlPlaneStore(db,{ active: { id: "test", key: Buffer.alloc(32,7) } });
  const before = await store.authenticateAccessToken(accessToken);
  assert.equal(before?.provisionedByTokenId,keyId);
  assert.equal(personalShareSignIn(before!,false),false);
  const rotated = await store.refresh(refreshToken);
  assert.ok(rotated);
  const after = await store.authenticateAccessToken(rotated.accessToken);
  assert.equal(after?.sessionId,before?.sessionId);
  assert.equal(after?.provisionedByTokenId,keyId);
  assert.equal(personalShareSignIn(after!,false),false);
});
