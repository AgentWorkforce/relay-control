import type { SqlExecutor } from "../../database.js";

/** Preserve event history and callback hashes while erasing delivery authority. */
export async function retireChatCallbacks(tx: SqlExecutor, grant: string, participant: string) {
  const retired = await tx.query<{ id: string }>(`UPDATE mcp_chat_event_subscriptions
    SET retired = true, status = 'cancelled', destination_ciphertext = '', agent_name = '', chat_identity_id = NULL,
      sender_filter = NULL, arguments = '{}'
    WHERE grant_id = $1 AND participant_id = $2 AND NOT retired RETURNING id`, [grant, participant]);
  if (retired.rows.length) await tx.query("DELETE FROM mcp_chat_event_deliveries WHERE subscription_id = ANY($1::text[])",
    [retired.rows.map(row => row.id)]);
}
