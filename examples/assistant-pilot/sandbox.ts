import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { PGlite } from "@electric-sql/pglite";
import type { Database, SqlExecutor } from "../../src/database.js";
import { AssistantRelay } from "../../src/assistants/client.js";
import { assistantApi, type Access } from "../../src/assistants/http.js";

export const digest = (token: string) => createHash("sha256").update(token).digest("hex");
export type Credentials = { partner: string; operator: string; owners: Record<string, string> };

function executor(client: Pick<PGlite, "query" | "exec">): SqlExecutor {
  return {
    query: async <T extends Record<string, unknown>>(query: string, args: unknown[] = []) =>
      ({ rows: (await client.query<T>(query, args)).rows }),
    exec: async sql => { await client.exec(sql); },
  };
}

// Single process, isolated data directory. No production credentials or external calls.
export async function sandbox(credentials: Credentials, dataDir?: string) {
  const owners = Object.entries(credentials.owners);
  const hashes = [credentials.partner, credentials.operator, ...owners.map(([, hash]) => hash)];
  if (!owners.length || owners.some(([user]) => !/^[A-Za-z0-9_-]{1,128}$/.test(user)) ||
      hashes.some(hash => !/^[a-f0-9]{64}$/.test(hash) || hash === digest("")) ||
      hashes.length !== new Set(hashes).size) throw Error("Invalid or overlapping pilot identities");

  const pg = new PGlite(dataDir);
  const db: Database = {
    ...executor(pg),
    transaction: run => pg.transaction(tx => run(executor(tx))),
    close: () => pg.close(),
  };
  const migration = await readFile(new URL("../../migrations/0129_assistant_connections.sql", import.meta.url), "utf8");
  await db.transaction(async tx => {
    await tx.exec("CREATE TABLE IF NOT EXISTS sandbox_version (version text PRIMARY KEY)");
    const version = (await tx.query("SELECT version FROM sandbox_version")).rows[0];
    if (version && version.version !== digest(migration)) throw Error("Sandbox schema changed");
    if (version) return;
    await tx.exec(migration);
    await tx.exec(`CREATE UNIQUE INDEX sandbox_active ON assistant_connections(scope,provider) WHERE revoked_at IS NULL;
      CREATE TABLE sandbox_deliveries (
        message_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        inbox text NOT NULL, request_id uuid UNIQUE NOT NULL, root_id bigint
      )`);
    await tx.query("INSERT INTO sandbox_version VALUES ($1)", [digest(migration)]);
  });
  const organizationId = "sandbox";
  const partner: Access = { role: "partner", organizationId };
  const grants = new Map<string, Access>([[credentials.partner, partner], [credentials.operator, partner]]);
  const customers = new Map<string, Extract<Access, {role:"owner"}>>();
  for (const [userId, hash] of owners) {
    const account: Extract<Access, {role:"owner"}> = {
      role: "owner", organizationId, userId,
      choices: (["dot", "grok-bot"] as const).map(provider => ({
        provider, bindingId: digest(JSON.stringify([userId,provider])), address: provider + "@sandbox",
      })),
    };
    grants.set(hash, account);
    customers.set(userId, account);
  }

  const relay = new AssistantRelay(db, "renewals", "sandbox", async (actor, binding) => {
    const peer = binding.provider;
    if (actor.organizationId !== organizationId || !customers.get(actor.userId)?.choices.some(c =>
      c.address === binding.address && c.bindingId === binding.bindingId && c.provider === peer)) throw Error("Assistant unavailable");
    const conversation_id = digest(JSON.stringify([actor.userId, peer]));
    return { callTool: async ({ name, arguments: input }) => {
      if (name === "read_relay_conversation" && input?.conversation_id === conversation_id && input.agent === binding.address) {
        const rows = (await db.query<{id:string; root:string|null; request_id:string}>(`
          SELECT message_id::text AS id, root_id::text AS root, request_id FROM sandbox_deliveries
          WHERE inbox=$1 AND ($2::bigint IS NULL OR message_id < $2)
          ORDER BY message_id DESC LIMIT 30`, [conversation_id,input.before ?? null])).rows;
        const earlier = rows.length === 30 ? rows.at(-1)!.id : null;
        const messages = rows.reverse().map(row => ({
          sender: peer, thread_id: row.root ?? row.id, mine: false, message_id: row.id,
          text: "[draft " + row.request_id + "] " + (row.root ? "Thursday at 2 pm Pacific works best." : "Tuesday at 10 am or Thursday at 2 pm Pacific."),
        }));
        return { content: [], structuredContent: { conversation_id, you: "review", earlier, messages } };
      }
      if (name !== "send_relay_message" || input?.to !== binding.address) throw Error("Unsupported tool");
      const receipt = (await db.query<{id:string}>(`
        INSERT INTO sandbox_deliveries (inbox,request_id,root_id) VALUES ($1,$2,$3)
        ON CONFLICT (request_id) DO UPDATE SET request_id=EXCLUDED.request_id
        WHERE sandbox_deliveries.inbox=EXCLUDED.inbox RETURNING message_id::text AS id`,
        [conversation_id,input.idempotency_key,input.reply_to ?? null])).rows[0];
      if (!receipt) throw Error("Invalid recipient");
      return { content: [], structuredContent: {
        from: "review", to: peer, to_address: binding.address, conversation_id, message_id: receipt.id,
      } };
    } };
  });

  const handler = assistantApi(relay, async token => grants.get(digest(token)) ?? null);
  return { handler, close: () => db.close() };
}
