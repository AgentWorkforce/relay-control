import { HOSTED_INBOX_PAGE_SIZE } from "./relaycast.js";
import type { Database, SqlExecutor } from "../database.js";
import type { ClaudeDeliveryScope } from "./claude-chat-delivery-attempts.js";
import { observeClaudeChat } from "./claude-chat-observation.js";

export class ClaudeChatInboxPageError extends Error { constructor() { super("Claude Chat inbox is unavailable."); } }

type Item = { message_id: string; seq: number };
const terminal = new Set(["delivered", "refused", "uncertain"]);
const owner = (s: ClaudeDeliveryScope) => [s.userId, s.workspaceId, s.grantId, s.participantId, s.relayWorkspaceId, s.relayAgentId];
const key = "user_id=$1 AND workspace_id=$2 AND grant_id=$3 AND participant_id=$4 AND relay_workspace_id=$5 AND relay_agent_id=$6";

/** Skip only a proven contiguous terminal prefix. Uncertain messages remain
 * in the upstream inbox and receipts; this cursor never acknowledges them. */
export class ClaudeChatInbox {
  constructor(readonly options: { database: Database; authorize(tx: SqlExecutor, scope: ClaudeDeliveryScope): Promise<void> }) {}

  async cursor(scope: ClaudeDeliveryScope): Promise<number> {
    return this.options.database.transaction(async tx => {
      await this.options.authorize(tx, scope);
      const row = (await tx.query<{ terminal_after_seq: string | number }>(
        `SELECT terminal_after_seq FROM claude_chat_inbox_offsets WHERE ${key}`, owner(scope))).rows[0];
      return Number(row?.terminal_after_seq ?? 0);
    });
  }

  async page<T extends Item>(scope: ClaudeDeliveryScope, after: number, items: T[]) {
    if (!Number.isSafeInteger(after) || after < 0 || items.length > HOSTED_INBOX_PAGE_SIZE
      || items.some((item, index) => !Number.isSafeInteger(item.seq) || item.seq <= (items[index - 1]?.seq ?? after)))
      throw new ClaudeChatInboxPageError();
    return this.options.database.transaction(async tx => {
      await this.options.authorize(tx, scope);
      await tx.query(`INSERT INTO claude_chat_inbox_offsets
        (user_id,workspace_id,grant_id,participant_id,relay_workspace_id,relay_agent_id)
        VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (participant_id,relay_workspace_id,relay_agent_id)
        DO UPDATE SET user_id=excluded.user_id,workspace_id=excluded.workspace_id,grant_id=excluded.grant_id,
          terminal_after_seq=CASE WHEN claude_chat_inbox_offsets.user_id=excluded.user_id
            AND claude_chat_inbox_offsets.workspace_id=excluded.workspace_id
            AND claude_chat_inbox_offsets.grant_id=excluded.grant_id
            THEN claude_chat_inbox_offsets.terminal_after_seq ELSE 0 END`, owner(scope));
      const current = Number((await tx.query<{ terminal_after_seq: string | number }>(
        `SELECT terminal_after_seq FROM claude_chat_inbox_offsets WHERE ${key} FOR UPDATE`, owner(scope))).rows[0]!.terminal_after_seq);
      const ids = items.map(item => item.message_id);
      const expired = await tx.query(`UPDATE claude_chat_delivery_attempts SET state='uncertain',updated_at=clock_timestamp()
        WHERE ${key} AND message_id=ANY($7::text[]) AND state='dispatching' AND lease_expires_at<=clock_timestamp() RETURNING message_id`, [...owner(scope), ids]);
      if (expired.rows.length) observeClaudeChat("uncertain", expired.rows.length);
      const rows = (await tx.query<{ message_id: string; state: string }>(
        `SELECT message_id,state FROM claude_chat_delivery_attempts WHERE ${key} AND message_id=ANY($7::text[])`, [...owner(scope), ids])).rows;
      const states = new Map(rows.map(row => [row.message_id, row.state]));
      let prefix = after;
      for (const item of items) {
        if (!terminal.has(states.get(item.message_id) ?? "")) break;
        prefix = item.seq;
      }
      // A later page cannot prove that an unscanned gap was terminal.
      if (after === current && prefix > current) await tx.query(
        `UPDATE claude_chat_inbox_offsets SET terminal_after_seq=$7 WHERE ${key}`, [...owner(scope), prefix]);
      return { deliveries: items.filter(item => !terminal.has(states.get(item.message_id) ?? "")),
        next_after_seq: items.at(-1)?.seq ?? null };
    });
  }
}
