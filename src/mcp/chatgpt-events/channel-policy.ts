import type { SqlExecutor } from "../../database.js";

export async function withinChannelLimit(tx: SqlExecutor, participant: string,
    channel: { channelId: string; replyThreadId: string; senderKind: string | null }, now: Date, messageId: string) {
    const counts = (await tx.query<{ channel: number; thread: number; agents: number }>(`SELECT
      count(DISTINCT e.payload->'data'->>'messageId')::int AS channel,
      count(DISTINCT e.payload->'data'->>'messageId') FILTER (WHERE e.payload->'data'->>'replyThreadId' = $4)::int AS thread,
      count(DISTINCT e.payload->'data'->>'messageId') FILTER (WHERE e.payload->'data'->>'replyThreadId' = $4
        AND e.payload->'data'->>'senderKind' IS DISTINCT FROM 'human')::int AS agents
      FROM mcp_chat_events e WHERE e.participant_id = $1 AND e.created_at > $2
        AND e.payload->>'name' = 'relay.channel_message' AND e.payload->'data'->>'channelId' = $3
        AND e.payload->'data'->>'messageId' <> $5
        AND EXISTS (SELECT 1 FROM mcp_chat_event_deliveries d WHERE d.event_id = e.id)`,
    [participant, new Date(now.getTime() - 10 * 60_000), channel.channelId, channel.replyThreadId, messageId])).rows[0]!;
    return counts.channel < 20 && counts.thread < 6 && (channel.senderKind === "human" || counts.agents < 2);
  }

