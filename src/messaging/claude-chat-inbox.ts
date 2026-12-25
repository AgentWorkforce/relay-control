import { HOSTED_INBOX_PAGE_SIZE } from "./relaycast.js";
import type { Database, SqlExecutor } from "../database.js";
import { CLAUDE_RECEIPT_OWNER_KEY, claudeReceiptOwner, type ClaudeDeliveryScope } from "./claude-chat-delivery-attempts.js";
import { observeClaudeChat } from "./claude-chat-observation.js";

export class ClaudeChatInboxPageError extends Error { constructor() { super("Claude Chat inbox is unavailable."); } }

type Item = { message_id: string; seq: number };
const terminal = new Set(["delivered", "refused", "uncertain"]);
const owner = claudeReceiptOwner;
const key = CLAUDE_RECEIPT_OWNER_KEY;

/** Filter terminal message IDs within one finite scan. A pushed reconciliation
 * starts at zero: upstream can reactivate older sequence numbers. */
export class ClaudeChatInbox {
  constructor(readonly options: { database: Database; authorize(tx: SqlExecutor, scope: ClaudeDeliveryScope): Promise<void> }) {}

  async page<T extends Item>(scope: ClaudeDeliveryScope, after: number, items: T[]) {
    if (!Number.isSafeInteger(after) || after < 0 || items.length > HOSTED_INBOX_PAGE_SIZE
      || items.some((item, index) => !Number.isSafeInteger(item.seq) || item.seq <= (items[index - 1]?.seq ?? after)))
      throw new ClaudeChatInboxPageError();
    return this.options.database.transaction(async tx => {
      await this.options.authorize(tx, scope);
      const ids = items.map(item => item.message_id);
      const expired = await tx.query(`UPDATE claude_chat_delivery_attempts SET state='uncertain',updated_at=clock_timestamp()
        WHERE ${key} AND message_id=ANY($6::text[]) AND state='dispatching' AND lease_expires_at<=clock_timestamp() RETURNING message_id`, [...owner(scope), ids]);
      if (expired.rows.length) observeClaudeChat("uncertain", expired.rows.length);
      const rows = (await tx.query<{ message_id: string; state: string }>(
        `SELECT message_id,state FROM claude_chat_delivery_attempts WHERE ${key} AND message_id=ANY($6::text[])`, [...owner(scope), ids])).rows;
      const states = new Map(rows.map(row => [row.message_id, row.state]));
      return { deliveries: items.filter(item => !terminal.has(states.get(item.message_id) ?? "")),
        next_after_seq: items.at(-1)?.seq ?? null };
    });
  }
}
