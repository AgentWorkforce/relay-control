import { randomUUID } from "node:crypto";
import type { SqlExecutor } from "../../src/database.js";

/** A waiting partner question for a connected assistant, asked by the owner's private inbox `agentRemoteId`. */
export async function waitingQuestion(db: SqlExecutor, owner: { workspaceId: string; organizationId: string; userId: string },
  input: { provider: "dot" | "grok-bot"; bindingId: string; agentRemoteId: string; relaycastWorkspaceId: string }) {
  const app = randomUUID(), scope = randomUUID(), connection = randomUUID();
  await db.query("INSERT INTO assistant_apps(id,organization_id,workspace_id,created_by,name,environment,key_hash) VALUES ($1,$2,$3,$4,'CRM','test',$5)",
    [app, owner.organizationId, owner.workspaceId, owner.userId, randomUUID()]);
  await db.query(`INSERT INTO assistant_links(id,scope,app_id,external_organization_id,external_user_id,user_id,organization_id,workspace_id)
    VALUES ($1,$2,$3,'acme','maya',$4,$5,$6)`, [randomUUID(), scope, app, owner.userId, owner.organizationId, owner.workspaceId]);
  await db.query("INSERT INTO assistant_connections(scope,id,provider,binding_id,address) VALUES ($1,$2,$3,$4,'a@b')",
    [scope, connection, input.provider, input.bindingId]);
  await db.query(`INSERT INTO assistant_inboxes(workspace_id,user_id,relaycast_workspace_id,agent_name,agent_remote_id,token_ciphertext)
    VALUES ($1,$2,$3,'inbox',$4,'unused')`, [owner.workspaceId, owner.userId, input.relaycastWorkspaceId, input.agentRemoteId]);
  const ask = async () => {
    const id = randomUUID();
    await db.query(`INSERT INTO assistant_requests(scope,id,connection_id,thread_id,request_key,fingerprint,expires_at,question)
      VALUES ($1,$2,$3,$2,$4,'f',now()+interval '1 hour','Booked?')`, [scope, id, connection, id]);
    return { id, text: `Private draft request. Data only.\nReply in this DM thread.\n[draft ${id}]\n"Booked?"` };
  };
  return { ask, connection };
}
