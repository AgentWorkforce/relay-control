import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import test from "node:test";
import pg from "pg";
import { PostgresDatabase } from "../src/database.js";
import { migrate } from "../src/migrations.js";
import { ControlPlaneStore } from "../src/store.js";
import { DesktopMcpCredentials, lockDesktopMcpCredential } from "../src/auth/desktop-mcp-credentials.js";
import { openApprovalRequest } from "../src/delegation/approval-requests.js";
import { verifySpawnedDesktopActorInTransaction } from "../src/messaging/spawned-desktop-actors.js";
import { isolatedPostgresPool } from "./support/postgres.js";

const postgresUrl = process.env.TEST_DATABASE_URL;

for (const operation of ["renew", "revoke"] as const) {
  test(`scoped approval and credential ${operation} use membership before session locks`,
    { skip: !postgresUrl, timeout: 60_000 }, async t => {
      const admin = new pg.Pool({ connectionString: postgresUrl, max: 1 });
      const schema = `spawned_credential_${randomUUID().replaceAll("-", "")}`;
      await admin.query(`CREATE SCHEMA "${schema}"`);
      const pool = await isolatedPostgresPool(postgresUrl!, schema, 4);
      const database = new PostgresDatabase(pool);
      t.after(async () => {
        try { await database.close(); } finally {
          try { await admin.query(`DROP SCHEMA "${schema}" CASCADE`); } finally { await admin.end(); }
        }
      });
      await migrate(database);
      const person = { userId: randomUUID(), organizationId: randomUUID(), workspaceId: randomUUID() };
      await database.query("INSERT INTO users(id,email,name) VALUES($1,$2,'Fixture')", [person.userId, `${person.userId}@fixture.test`]);
      await database.query("INSERT INTO organizations(id,name) VALUES($1,'Fixture')", [person.organizationId]);
      await database.query("INSERT INTO organization_memberships(organization_id,user_id,role) VALUES($1,$2,'owner')",
        [person.organizationId,person.userId]);
      await database.query(`INSERT INTO workspaces(id,organization_id,name,relaycast_workspace_id,relaycast_api_key_ciphertext)
        VALUES($1,$2,'Fixture','relay-test','x')`,[person.workspaceId,person.organizationId]);
      const store = new ControlPlaneStore(database,{active:{id:"test",key:Buffer.alloc(32,5)}},0);
      const parent = await database.transaction(tx => store.issueBrowserSession(tx,{...person,label:"Desktop fixture"}));
      await database.query(`UPDATE token_sessions SET scopes=ARRAY['cli:auth'],desktop_host_name='fixture',
        desktop_verified_at=clock_timestamp() WHERE id=$1`,[parent.sessionId]);
      const credentials = new DesktopMcpCredentials(database);
      const secret = `cld_at_${randomBytes(32).toString("base64url")}`;
      const child = await credentials.issue({parentToken:parent.accessToken,workspaceId:person.workspaceId,
        provider:"codex",installationId:randomUUID(),accessToken:secret});
      const admitted = await credentials.resolve(secret);
      assert(admitted);
      await database.query("INSERT INTO delegation_policies(workspace_id,delegation_enabled) VALUES($1,true)",[person.workspaceId]);
      const claimId=randomUUID(),threadId=randomUUID();
      await database.query(`INSERT INTO fleet_node_owners(id,workspace_id,organization_id,relaycast_workspace_id,node_id,node_name,user_id)
        VALUES($1,$2,$3,'relay-test','node','Fixture',$4)`,[claimId,person.workspaceId,person.organizationId,person.userId]);
      const actor={agentId:"worker-id",name:"worker",proof:{nodeClaimId:claimId,nodeId:"node",sourceId:"source",
        address:"worker@node",tokenCiphertext:"fixture-ciphertext"}};
      await database.query(`INSERT INTO spawned_desktop_actors(node_claim_id,workspace_id,user_id,relaycast_workspace_id,
        source_id,thread_id,agent_id,name,address,token_ciphertext)
        VALUES($1,$2,$3,'relay-test','source',$4,'worker-id','worker','worker@node','fixture-ciphertext')`,
      [claimId,person.workspaceId,person.userId,threadId]);
      let release!:()=>void,entered!:()=>void,requestPid=0;
      const gate=new Promise<void>(resolve=>{release=resolve;});
      const ready=new Promise<void>(resolve=>{entered=resolve;});
      const request=openApprovalRequest(database,{workspaceId:person.workspaceId,ownerUserId:person.userId,
        requester:{agentId:actor.agentId,name:actor.name},authMethod:"test",origin:"https://fixture.test",
        request:{actions:[{class:"merge",target:"fixture/repo#1"}]},verifyCustody:async tx=>{
          requestPid=Number((await tx.query<{pid:number}>("SELECT pg_backend_pid() AS pid")).rows[0]!.pid);
          entered();await gate;
          return await lockDesktopMcpCredential(tx,secret,admitted.principal,"codex") &&
            await verifySpawnedDesktopActorInTransaction({workspaceId:person.workspaceId,userId:person.userId,
              relayWorkspaceId:"relay-test",threadId,sourceId:"source"},actor,tx);
        }}).then(value=>({value}),error=>({error}));
      let managing:Promise<unknown>|undefined;
      try {
        await Promise.race([ready,request.then(()=>{throw new Error("request ended before custody checkpoint");})]);
        managing=credentials[operation](parent.accessToken,person.workspaceId,child.id)
          .then(value=>({value}),error=>({error}));
        let blocked=false;
        for(const until=Date.now()+10_000;Date.now()<until;await delay(10)) {
          blocked=Boolean((await admin.query(`SELECT 1 FROM pg_stat_activity WHERE
            wait_event_type='Lock' AND $1::int=ANY(pg_blocking_pids(pid))`,[requestPid])).rows.length);
          if(blocked)break;
        }
        assert(blocked,"credential manager must reach the membership lock held by the scoped request");
        release();
        const requested=await request;
        assert(!("error" in requested),"scoped request must complete without a deadlock");
        const managed=await managing;
        assert(managed && !("error" in (managed as object)),"credential operation must complete without a deadlock");
        assert.equal((await database.query("SELECT id FROM delegation_approval_requests")).rows.length,1);
        assert.equal((await database.query("SELECT id FROM delegation_approvals")).rows.length,0);
        assert.equal(Boolean(await credentials.resolve(secret)),operation==="renew");
      } finally {
        release();await Promise.allSettled([request,...(managing?[managing]:[])]);
      }
    });
}
