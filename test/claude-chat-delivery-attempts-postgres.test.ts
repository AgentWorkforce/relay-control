import assert from "node:assert/strict";
import pg from "pg";
import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { migrate } from "../src/migrations.js";
import { repairClaudeAcknowledgements } from "../src/messaging/claude-chat-acknowledgements.js";
import { deliveryFixture, verifyDeliveryAttempts, verifyDeliveryDeferral, verifyDeliveryRebinding, verifyParticipantReprovision } from "./claude-chat-delivery-attempts.fixture.js";

const postgresUrl = process.env.TEST_DATABASE_URL;
test("PostgreSQL certain non-delivery backs off without ACK and fences the old attempt",
  {skip:!postgresUrl?"TEST_DATABASE_URL is not set":false},t=>verifyDeliveryDeferral(t,postgresUrl));
test("PostgreSQL Claude delivery concurrent claims and restart never repeat an uncertain dispatch",
  { skip: !postgresUrl ? "TEST_DATABASE_URL is not set" : false }, t => verifyDeliveryAttempts(t, postgresUrl));
test("PostgreSQL Claude delivery receipts remain fenced across association generations",
  { skip: !postgresUrl ? "TEST_DATABASE_URL is not set" : false }, t => verifyDeliveryRebinding(t, postgresUrl));
test("PostgreSQL Claude delivery fences survive participant deletion and same-actor reprovision",
  { skip: !postgresUrl ? "TEST_DATABASE_URL is not set" : false }, t => verifyParticipantReprovision(t, postgresUrl));

test("PostgreSQL retains every Claude route invalidation trigger and limits updates to authority columns",
  { skip: !postgresUrl ? "TEST_DATABASE_URL is not set" : false }, async t => {
    const f = await deliveryFixture(t, postgresUrl);
    await t.test("0176 restores the caller's lock timeout before subsequent migrations and grants", async () => {
      const sql = await readFile(new URL("../migrations/0176_claude_chat_delivery_attempts.sql", import.meta.url), "utf8");
      await f.database.transaction(async tx => {
        // Replay only 0176 against empty copies of its dependencies, without touching the fixture's routes.
        const schema = "claude_replay_" + randomUUID().replaceAll("-", "");
        await tx.exec("SAVEPOINT replay");
        await tx.exec(`CREATE SCHEMA ${schema}`);
        for (const table of ["users", "workspaces", "hosted_relay_participants", "mcp_oauth_grants",
          "mcp_chat_identities", "organization_memberships"]) {
          await tx.exec(`CREATE TABLE ${schema}.${table} (LIKE ${table} INCLUDING INDEXES)`);
        }
        await tx.exec(`SET LOCAL search_path TO ${schema}`);
        await tx.exec("SAVEPOINT before_0176");
        for (const prior of ["0", "735ms", "30s"]) {
          await tx.query("SELECT set_config('lock_timeout', $1, true)", [prior]);
          const expected=prior==="0"||prior==="30s"?"1s":prior;
          await tx.exec(sql.replace("CREATE TABLE claude_chat_delivery_attempts",`IF current_setting('lock_timeout') <> '${expected}' THEN
            RAISE EXCEPTION '0176 effective lock timeout was not capped correctly'; END IF;
            CREATE TABLE claude_chat_delivery_attempts`));
          assert.equal((await tx.query("SHOW lock_timeout")).rows[0]!.lock_timeout, prior);
          await tx.exec("ROLLBACK TO SAVEPOINT before_0176");
        }
        await tx.exec("ROLLBACK TO SAVEPOINT replay");
      });
    });
    assert.equal((await f.database.query("SELECT 1 FROM pg_indexes WHERE schemaname=current_schema() AND indexname='claude_chat_delivery_attempts_participant_idx'")).rows.length,1);
    assert.equal((await f.database.query("SELECT 1 FROM pg_indexes WHERE schemaname=current_schema() AND indexname IN ('claude_chat_delivery_attempts_workspace_idx','claude_chat_routes_workspace_idx')")).rows.length,2);
    const functions=(await f.database.query<{prosecdef:boolean;proconfig:string[]}>(`SELECT prosecdef,proconfig FROM pg_proc
      WHERE pronamespace=current_schema()::regnamespace AND proname IN ('invalidate_claude_chat_route','clear_claude_chat_push_secret')`)).rows;
    assert.equal(functions.length,2);
    for(const fn of functions){assert.equal(fn.prosecdef,false);assert.ok(fn.proconfig.includes("search_path=pg_catalog, public, pg_temp"));}
    const rows = (await f.database.query<{ tgname: string; definition: string }>(
      `SELECT t.tgname, pg_get_triggerdef(t.oid) AS definition
         FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
        WHERE c.relnamespace = current_schema()::regnamespace
          AND NOT t.tgisinternal AND starts_with(t.tgname, 'claude_route_')
        ORDER BY t.tgname`)).rows;
    assert.deepEqual(rows.map(row => row.tgname), ["claude_route_clear_push_secret", "claude_route_grant_change",
      "claude_route_identity_change", "claude_route_membership_change", "claude_route_participant_change", "claude_route_workspace_change"]);
    for (const row of rows.filter(row => row.tgname !== "claude_route_clear_push_secret")) {
      assert.match(row.definition, /UPDATE OF/);
      assert.doesNotMatch(row.definition, /updated_at/);
    }
  });


test("PostgreSQL migration rejects an unprivileged authority writer and accepts least-column trigger grants",
  {skip:!postgresUrl?"TEST_DATABASE_URL is not set":false},async t=>{
    const f=await deliveryFixture(t,postgresUrl),role="claude_writer_"+randomUUID().replaceAll("-","");
    await f.database.exec(`CREATE ROLE "${role}" NOLOGIN`);
    const roleAdmin=new pg.Pool({connectionString:postgresUrl!,max:1});
    t.after(async()=>{try{await roleAdmin.query(`DROP OWNED BY "${role}"; DROP ROLE "${role}"`);}finally{await roleAdmin.end();}});
    const schema=(await f.database.query<{schema:string}>("SELECT current_schema() AS schema")).rows[0]!.schema;
    await f.database.exec(`GRANT USAGE ON SCHEMA "${schema}" TO "${role}";
      GRANT SELECT,UPDATE,DELETE ON organization_memberships TO "${role}";
      GRANT SELECT(id,organization_id) ON workspaces TO "${role}";
      -- Existing 0145/0165 membership-trigger permissions, before Claude grants.
      GRANT SELECT,INSERT,UPDATE ON workspace_messaging_policy,session_audience_role_history TO "${role}";
      GRANT USAGE ON SEQUENCE session_audience_role_history_id_seq TO "${role}";`);
    await assert.rejects(migrate(f.database),/Claude Chat invalidation privileges missing/);
    await f.database.exec(`GRANT DELETE ON claude_chat_routes TO "${role}";
      GRANT SELECT(user_id,workspace_id) ON claude_chat_routes TO "${role}";
      GRANT SELECT(participant_id) ON claude_chat_push_credentials TO "${role}";
      GRANT UPDATE(credential_ciphertext,agent_credential_hash,updated_at) ON claude_chat_push_credentials TO "${role}";`);
    await migrate(f.database);
    await f.database.query(`INSERT INTO claude_chat_routes(id,user_id,workspace_id,grant_id,identity_id,participant_id,
      relay_workspace_id,relay_agent_id,native_organization_id,native_session_id)
      SELECT $1,$2,$3,$4,id,$5,$6,$7,$8,$9 FROM mcp_chat_identities WHERE grant_id=$4 AND participant_id=$5`,
      [f.scope.associationId,f.scope.userId,f.scope.workspaceId,f.scope.grantId,f.scope.participantId,
       f.scope.relayWorkspaceId,f.scope.relayAgentId,f.scope.nativeOrganizationId,f.scope.nativeSessionId]);
    await f.database.query(`INSERT INTO claude_chat_push_credentials(participant_id,relay_workspace_id,relay_agent_id,
      agent_credential_hash,node_id,node_name,credential_ciphertext,updated_at) VALUES($1,$2,$3,'fixture','fixture','fixture','fixture',now())`,
      [f.scope.participantId,f.scope.relayWorkspaceId,f.scope.relayAgentId]);
    await f.database.transaction(async tx=>{
      await tx.exec(`SET LOCAL ROLE "${role}"`);
      await tx.query("UPDATE organization_memberships SET role='admin' WHERE organization_id=$1 AND user_id=$2",[f.owner.organizationId,f.owner.userId]);
    });
    assert.equal((await f.database.query("SELECT 1 FROM claude_chat_routes WHERE id=$1",[f.scope.associationId])).rows.length,0);
    assert.deepEqual((await f.database.query("SELECT credential_ciphertext,agent_credential_hash FROM claude_chat_push_credentials WHERE participant_id=$1",[f.scope.participantId])).rows[0],
      {credential_ciphertext:null,agent_credential_hash:""});
});

test("PostgreSQL a grant-only writer must satisfy trigger privileges before revocation",
  {skip:!postgresUrl?"TEST_DATABASE_URL is not set":false},async t=>{
    const f=await deliveryFixture(t,postgresUrl),role="claude_grant_writer_"+randomUUID().replaceAll("-","");
    await f.database.exec(`CREATE ROLE "${role}" NOLOGIN`);
    const roleAdmin=new pg.Pool({connectionString:postgresUrl!,max:1});
    t.after(async()=>{try{await roleAdmin.query(`DROP OWNED BY "${role}"; DROP ROLE "${role}"`);}finally{await roleAdmin.end();}});
    const schema=(await f.database.query<{schema:string}>("SELECT current_schema() AS schema")).rows[0]!.schema;
    await f.database.exec(`GRANT USAGE ON SCHEMA "${schema}" TO "${role}";
      GRANT SELECT(id),UPDATE(revoked_at) ON mcp_oauth_grants TO "${role}";`);
    // Re-running the migrator also checks a writer added after all DDL was applied.
    await assert.rejects(migrate(f.database),/Claude Chat invalidation privileges missing/);
    await f.database.exec(`GRANT DELETE ON claude_chat_routes TO "${role}";
      GRANT SELECT(grant_id) ON claude_chat_routes TO "${role}";
      GRANT SELECT(participant_id) ON claude_chat_push_credentials TO "${role}";
      GRANT UPDATE(credential_ciphertext,agent_credential_hash,updated_at) ON claude_chat_push_credentials TO "${role}";`);
    await migrate(f.database);
    await f.database.query(`INSERT INTO claude_chat_routes(id,user_id,workspace_id,grant_id,identity_id,participant_id,
      relay_workspace_id,relay_agent_id,native_organization_id,native_session_id)
      SELECT $1,$2,$3,$4,id,$5,$6,$7,$8,$9 FROM mcp_chat_identities WHERE grant_id=$4 AND participant_id=$5`,
      [f.scope.associationId,f.scope.userId,f.scope.workspaceId,f.scope.grantId,f.scope.participantId,
       f.scope.relayWorkspaceId,f.scope.relayAgentId,f.scope.nativeOrganizationId,f.scope.nativeSessionId]);
    await f.database.query(`INSERT INTO claude_chat_push_credentials(participant_id,relay_workspace_id,relay_agent_id,
      agent_credential_hash,node_id,node_name,credential_ciphertext,updated_at) VALUES($1,$2,$3,'fixture','fixture','fixture','fixture',now())`,
      [f.scope.participantId,f.scope.relayWorkspaceId,f.scope.relayAgentId]);
    await f.database.transaction(async tx=>{
      await tx.exec(`SET LOCAL ROLE "${role}"`);
      await tx.query("UPDATE mcp_oauth_grants SET revoked_at=clock_timestamp() WHERE id=$1",[f.scope.grantId]);
    });
    assert.equal((await f.database.query("SELECT 1 FROM claude_chat_routes WHERE id=$1",[f.scope.associationId])).rows.length,0);
    assert.deepEqual((await f.database.query("SELECT credential_ciphertext,agent_credential_hash FROM claude_chat_push_credentials WHERE participant_id=$1",[f.scope.participantId])).rows[0],
      {credential_ciphertext:null,agent_credential_hash:""});
});

test("PostgreSQL unsent ACK reservations consume no attempt and stale reservations cannot charge",
  {skip:!postgresUrl?"TEST_DATABASE_URL is not set":false},async t=>{
    const f=await deliveryFixture(t,postgresUrl);
    for(const messageId of ["9101","9102","9103","9104"]){
      const scope={...f.scope,messageId},claim=(await f.store.claim(scope,"desktop","delivery-"+messageId))!;
      await f.store.begin(scope,"desktop",claim.attemptId);await f.store.settle(scope,"desktop",claim.attemptId,"delivered");
    }
    await f.database.exec("UPDATE claude_chat_delivery_attempts SET created_at=clock_timestamp()-interval '1 day',updated_at=clock_timestamp()");
    assert.ok((await f.store.acknowledgementSummary(f.scope)).oldest_pending_seconds<5,"ACK age begins at settlement, not an old claim");
    const [reserved]=await f.store.pendingAcknowledgements(f.scope);assert.ok(reserved);
    assert.equal((await f.database.query<{count:string}>("SELECT sum(ack_attempts)::text AS count FROM claude_chat_delivery_attempts")).rows[0]!.count,"0");
    const scope={...f.scope,messageId:reserved.message_id};
    await f.database.query("UPDATE claude_chat_delivery_attempts SET next_ack_at=clock_timestamp()-interval '1 second' WHERE message_id=$1",[reserved.message_id]);
    // Other rows are held back only in this test so the next reservation is for the same message.
    await f.database.query("UPDATE claude_chat_delivery_attempts SET next_ack_at=clock_timestamp()+interval '1 hour' WHERE message_id<>$1",[reserved.message_id]);
    const [next]=await f.store.pendingAcknowledgements(scope);assert.ok(next);
    assert.equal(await f.store.acknowledgementAttempted(scope,reserved),false);
    assert.equal(await f.store.acknowledgementAttempted(scope,next),true);
    assert.equal(await f.store.acknowledgementAttempted(scope,next),false);
    const counts=(await f.database.query<{message_id:string;ack_attempts:number}>("SELECT message_id,ack_attempts FROM claude_chat_delivery_attempts ORDER BY message_id")).rows;
    for(const row of counts)assert.equal(row.ack_attempts,row.message_id===reserved.message_id?1:0);
});

test("PostgreSQL a stalled first ACK leaves the other three receipts uncharged",
  {skip:!postgresUrl?"TEST_DATABASE_URL is not set":false},async t=>{
    const f=await deliveryFixture(t,postgresUrl);
    for(const messageId of ["88001","88002","88003","88004"]){
      const scope={...f.scope,messageId},claim=(await f.store.claim(scope,"desktop","stall-"+messageId))!;
      await f.store.begin(scope,"desktop",claim.attemptId);await f.store.settle(scope,"desktop",claim.attemptId,"delivered");
    }
    const sent:string[]=[];
    await repairClaudeAcknowledgements({scope:f.scope,attempts:f.store,observe:()=>{},
      send:async id=>{sent.push(id);await new Promise(()=>{});}});
    assert.equal(sent.length,1);
    const rows=(await f.database.query<{delivery_id:string;ack_attempts:number;state:string;acknowledged_at:null}>(
      "SELECT delivery_id,ack_attempts,state,acknowledged_at FROM claude_chat_delivery_attempts")).rows;
    assert.equal(rows.length,4);
    for(const row of rows){assert.equal(row.ack_attempts,row.delivery_id===sent[0]?1:0);assert.equal(row.state,"delivered");assert.equal(row.acknowledged_at,null);}
});

test("PostgreSQL accounting failure after an ACK send retains the receipt and dispatch fence",
  {skip:!postgresUrl?"TEST_DATABASE_URL is not set":false},async t=>{
    const f=await deliveryFixture(t,postgresUrl),claim=(await f.store.claim(f.scope,"desktop","accounting-failure"))!;
    await f.store.begin(f.scope,"desktop",claim.attemptId);await f.store.settle(f.scope,"desktop",claim.attemptId,"delivered");
    // Fault injection only in this disposable schema: an attempted charge must roll back.
    await f.database.exec("ALTER TABLE claude_chat_delivery_attempts ADD CONSTRAINT fixture_ack_accounting_failure CHECK(ack_attempts=0)");
    let sent=0;
    await repairClaudeAcknowledgements({scope:f.scope,attempts:f.store,observe:()=>{},send:async()=>{sent++;}});
    assert.equal(sent,1);
    assert.deepEqual((await f.database.query("SELECT ack_attempts,state,acknowledged_at,ack_unavailable_at FROM claude_chat_delivery_attempts")).rows[0],
      {ack_attempts:0,state:"delivered",acknowledged_at:null,ack_unavailable_at:null});
    assert.equal(await f.store.claim(f.scope,"another-desktop"),null);
});
