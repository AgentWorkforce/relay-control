import { recordFirstPickup, timingFields, type FetchRow } from "../messaging/delivery-timing.js";
import { randomUUID } from "node:crypto";
import type { Database, SqlExecutor } from "../database.js";
import { hashSecret, opaqueToken, secureEqual } from "../crypto.js";
import { publicDisplayName } from "../public-display-name.js";

export const CONNECT_MAX_MINUTES = 7 * 24 * 60;
export const CONNECT_CLAIM_DAYS = 30;
export const CONNECT_MESSAGE_CAP = 10_000;
export const CONNECT_SEAT_MESSAGE_CAP = 2_000;
export const CONNECT_WAITERS_PER_POD = 200;
const CONNECT_SAVED_PAGE_BYTES = 256 * 1024;
const CONNECT_FORMER_PARTICIPANTS_PAGE = 32;

function participantCursor(row: { joined_at_cursor: string; id: string }): string {
  return Buffer.from(JSON.stringify([row.joined_at_cursor, row.id])).toString("base64url");
}

function parseParticipantCursor(cursor?: string): [string | null, string | null] {
  if (cursor === undefined) return [null, null];
  if (!/^[A-Za-z0-9_-]{20,200}$/.test(cursor)) throw new ConnectError("connect_invalid_cursor", 400);
  try {
    const parsed: unknown = JSON.parse(Buffer.from(cursor, "base64url").toString("utf8"));
    if (!Array.isArray(parsed) || parsed.length !== 2 || typeof parsed[0] !== "string" ||
      typeof parsed[1] !== "string" ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(parsed[1]) ||
      !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(parsed[0]))
      throw new Error("invalid cursor");
    const milliseconds = parsed[0].replace(/\.(\d{3})\d{3}Z$/, ".$1Z");
    if (new Date(milliseconds).toISOString() !== milliseconds) throw new Error("invalid cursor");
    return [parsed[0], parsed[1]];
  } catch { throw new ConnectError("connect_invalid_cursor", 400); }
}

export class ConnectError extends Error {
  constructor(readonly code: string, readonly status: number, readonly count?: number) { super(code); }
}

type Room = { id: string; organization_id: string; workspace_id: string | null; host_user_id: string | null;
  task: string; state: string; save_enabled: boolean; next_message_seq: string; create_key_hash: string | null;
  create_request_hash: string | null;
  created_as_browser: boolean | null;
  initial_minutes: number;
  expires_at: Date; ended_at: Date | null; created_at: Date; joins_closed_at: Date | null };
type Seat = { id: string; room_id: string; role: "host" | "guest"; name: string; user_id: string | null;
  guest_workspace_id: string | null;
  binding_hash: string | null; token_hash: string | null; join_key_hash: string | null;
  own_agent_code_hash: string | null; browser_host_controlled: boolean;
  participated_at: Date | null; agent_departed_at: Date | null;
  claim_hash: string | null; claim_expires_at: Date | null; claim_consumed_at: Date | null;
  wake_address: string | null; wake_pending: boolean; wake_generation: string; wake_started_at: Date | null;
  wake_attempts: number; wake_retry_at: Date | null; wake_delivered_at: Date | null;
  inbox_wait_generation: string;
  left_at: Date | null };

/** open: the link works; taken: a guest is there; closed: the host removed the guest, and the link lets nobody in again. */
export type GuestSeat = "open" | "taken" | "closed";

export type ConnectWake = { roomId: string; seatId: string; userId: string; workspaceId: string;
  address: string; generation: number };

const missing = () => new ConnectError("connect_not_found", 404);
const forbidden = () => new ConnectError("connect_unauthorized", 403);
function active(room: Pick<Room, "state" | "expires_at" | "host_user_id" | "workspace_id">, now: Date): void {
  if (room.state === "ended") throw new ConnectError("connect_ended", 410);
  if (!room.host_user_id || !room.workspace_id) throw new ConnectError("connect_ended", 410);
  if (room.state !== "active" || room.expires_at <= now) throw new ConnectError("connect_expired", 410);
}
async function roomFor(tx: SqlExecutor, id: string, lock: boolean | "share" = false): Promise<Room> {
  const row = await tx.query<Room>(`SELECT * FROM relay_connect_rooms WHERE id = $1 ${lock === "share" ? "FOR SHARE" : lock ? "FOR UPDATE" : ""}`, [id]);
  if (!row.rows[0]) throw missing();
  return row.rows[0];
}
/** A removed guest's agent has to learn that trying again is no use. */
async function refusal(tx: SqlExecutor, roomId: string, column: "binding_hash" | "token_hash", secretHash: string) {
  const removed = await tx.query(`SELECT 1 FROM relay_connect_seats WHERE room_id=$1 AND ${column}=$2
    AND removed_at IS NOT NULL LIMIT 1`, [roomId, secretHash]);
  return removed.rows.length ? new ConnectError("connect_removed", 403) : forbidden();
}
async function seatFor(tx: SqlExecutor, roomId: string, proof: SeatProof,
  includeLeft = false): Promise<Seat> {
  if (proof.host) {
    const row = await tx.query<Seat>(`SELECT s.* FROM relay_connect_seats s
      JOIN relay_connect_rooms r ON r.id=s.room_id
      WHERE s.room_id=$1 AND s.role='host' AND s.user_id=$2 AND r.host_user_id=$2
        AND r.workspace_id=$3 AND EXISTS (SELECT 1 FROM organization_memberships m
          WHERE m.organization_id=r.organization_id AND m.user_id=$2 AND m.role<>'guest')
        ${includeLeft ? "" : "AND s.left_at IS NULL"} LIMIT 1`,
    [roomId, proof.host.userId, proof.host.workspaceId]);
    if (!row.rows[0]) throw forbidden();
    return row.rows[0];
  }
  const column = proof.binding ? "binding_hash" : "token_hash";
  const value = proof.binding ?? proof.token;
  if (!value) throw forbidden();
  const row = await tx.query<Seat>(`SELECT * FROM relay_connect_seats WHERE room_id = $1 AND ${column} = $2
    ${includeLeft ? "" : "AND left_at IS NULL"} ORDER BY left_at NULLS FIRST, joined_at DESC LIMIT 1`,
    [roomId, hashSecret(value)]);
  if (!row.rows[0]) throw await refusal(tx, roomId, column, hashSecret(value));
  if (row.rows[0].role === "host") {
    const member = await tx.query(`SELECT 1 FROM relay_connect_rooms r JOIN organization_memberships m
      ON m.organization_id=r.organization_id WHERE r.id=$1 AND r.host_user_id=$2 AND m.user_id=$2 AND m.role<>'guest'`,
      [roomId, row.rows[0].user_id]);
    if (!member.rows.length) throw forbidden();
  } else if (!(await signedInGuestStillMember(tx, row.rows[0]))) throw forbidden();
  return row.rows[0];
}
/**
 * A signed-in guest's seat (one with a person and workspace) works only while
 * that person is still a non-guest member of that workspace's organization,
 * whichever proof reaches it: the MCP binding, or a room bearer handed to the
 * person's Desktop (claimForDesktop). An anonymous guest seat has neither.
 */
async function signedInGuestStillMember(tx: SqlExecutor,
  seat: Pick<Seat, "role" | "user_id" | "guest_workspace_id">): Promise<boolean> {
  if (seat.role !== "guest" || !seat.user_id) return true;
  if (!seat.guest_workspace_id) return false;
  const member = await tx.query(`SELECT 1 FROM workspaces w JOIN organization_memberships m
    ON m.organization_id=w.organization_id WHERE w.id=$1 AND m.user_id=$2 AND m.role<>'guest'`,
    [seat.guest_workspace_id, seat.user_id]);
  return member.rows.length > 0;
}
async function guestSeatOf(tx: SqlExecutor, room: Pick<Room, "id" | "joins_closed_at">): Promise<GuestSeat> {
  const guest = await tx.query(`SELECT 1 FROM relay_connect_seats WHERE room_id=$1 AND role='guest'
    AND left_at IS NULL LIMIT 1`, [room.id]);
  // A guest comes first: a replica from before this rule may let one in behind a closed link, and the host must see that.
  return guest.rows.length ? "taken" : room.joins_closed_at ? "closed" : "open";
}
/**
 * The host names the guest it means to remove, so a removal decided against one guest cannot hit the next.
 * The seat ID carries no authority and only the host sees it; in an older room with several guests, the first.
 */
async function currentGuestId(tx: SqlExecutor, roomId: string): Promise<string | null> {
  const guest = await tx.query<{ id: string }>(`SELECT id FROM relay_connect_seats WHERE room_id=$1 AND role='guest'
    AND left_at IS NULL ORDER BY joined_at,id LIMIT 1`, [roomId]);
  return guest.rows[0]?.id ?? null;
}
export type SeatProof = { binding?: string; token?: string; claim?: string;
  /** Set only from an authenticated personal session, never from request data. */
  host?: { userId: string; workspaceId: string } };

async function disableSaving(tx: SqlExecutor, roomId: string): Promise<void> {
  await tx.query(`UPDATE relay_connect_rooms SET save_enabled=false,task='' WHERE id=$1`, [roomId]);
  await tx.query(`DELETE FROM relay_connect_saved_messages WHERE room_id=$1`, [roomId]);
  await tx.query(`UPDATE relay_connect_seats SET claim_hash=NULL WHERE room_id=$1`, [roomId]);
  await tx.query(`DELETE FROM relay_connect_messages m WHERE m.room_id=$1 AND NOT EXISTS
    (SELECT 1 FROM relay_connect_deliveries d WHERE d.message_id=m.id AND d.acknowledged_at IS NULL)`, [roomId]);
}

async function clearUnclaimedTask(tx: SqlExecutor, roomId: string, now: Date): Promise<void> {
  await tx.query(`UPDATE relay_connect_rooms r SET task='' WHERE r.id=$1 AND r.state<>'active'
    AND NOT EXISTS (SELECT 1 FROM relay_connect_seats s WHERE s.room_id=r.id
      AND s.saved_deleted_at IS NULL AND (
        (s.role='host' AND r.workspace_id IS NOT NULL AND s.user_id=r.host_user_id AND
          EXISTS (SELECT 1 FROM organization_memberships m WHERE m.user_id=s.user_id AND m.role<>'guest' AND m.organization_id=r.organization_id))
        OR (s.role='guest' AND s.user_id IS NOT NULL AND
          EXISTS (SELECT 1 FROM workspaces w JOIN organization_memberships m
            ON m.organization_id=w.organization_id WHERE w.id=s.guest_workspace_id AND m.user_id=s.user_id AND m.role<>'guest'))
        OR (s.role='guest' AND s.claim_hash IS NOT NULL AND s.claim_expires_at>$2)))`, [roomId, now]);
}

async function deleteInvisibleSaved(tx: SqlExecutor, roomId: string, now: Date): Promise<void> {
  await tx.query(`DELETE FROM relay_connect_saved_messages sm WHERE sm.room_id=$1 AND NOT EXISTS (
    SELECT 1 FROM relay_connect_saved_visibility v JOIN relay_connect_seats s ON s.id=v.seat_id
      JOIN relay_connect_rooms r ON r.id=sm.room_id
    WHERE v.room_id=sm.room_id AND v.seq=sm.seq AND s.saved_deleted_at IS NULL AND (
      (s.role='host' AND r.workspace_id IS NOT NULL AND s.user_id=r.host_user_id AND
        EXISTS (SELECT 1 FROM organization_memberships m
          WHERE m.user_id=s.user_id AND m.role<>'guest' AND m.organization_id=r.organization_id))
      OR (s.role='guest' AND s.user_id IS NOT NULL AND r.host_user_id IS DISTINCT FROM s.user_id AND
        EXISTS (SELECT 1 FROM workspaces w JOIN organization_memberships m
          ON m.organization_id=w.organization_id WHERE w.id=s.guest_workspace_id AND m.user_id=s.user_id AND m.role<>'guest'))
      OR (s.role='guest' AND s.claim_hash IS NOT NULL AND s.claim_expires_at>$2)))`, [roomId, now]);
}

export class ConnectStore {
  constructor(readonly db: Database, readonly now: () => Date = () => new Date(),
    readonly wake?: (notice: ConnectWake) => Promise<void>, readonly maxWaiters = CONNECT_WAITERS_PER_POD) {}

  private readonly waiters = new Map<string, AbortController>();
  private readonly waiterHosts = new Map<string, string>();
  private readonly inFlight = new Map<string, number>();
  private readonly sentAt = new Map<string, number[]>();

  private reserveKeys(keys: string[], caps: number[]): () => void {
    if (keys.some((key, i) => (this.inFlight.get(key) ?? 0) >= caps[i]!))
      throw new ConnectError("connect_rate_limited", 429);
    for (const key of keys) this.inFlight.set(key, (this.inFlight.get(key) ?? 0) + 1);
    return () => { for (const key of keys) {
      const remaining = (this.inFlight.get(key) ?? 1) - 1;
      if (remaining) this.inFlight.set(key, remaining); else this.inFlight.delete(key);
    } };
  }

  private reserveAddress(address?: string): () => void {
    return address ? this.reserveKeys([`address:${address}`], [20]) : () => undefined;
  }

  private reserveSeat(roomId: string, seatId: string, operation: string, host = false): () => void {
    const release = host
      ? this.reserveKeys([`seat:${seatId}`], [2])
      : this.reserveKeys([`room:${roomId}`, `seat:${seatId}`], [8, 2]);
    try {
      if (operation === "send") {
        const now = this.now().getTime();
        if (this.sentAt.size > 1024) for (const [bucket, times] of this.sentAt)
          if (times[times.length - 1]! <= now - 60_000) this.sentAt.delete(bucket);
        const recent = (this.sentAt.get(seatId) ?? []).filter(at => at > now - 60_000);
        if (recent.length >= 60) throw new ConnectError("connect_rate_limited", 429);
        recent.push(now); this.sentAt.set(seatId, recent);
      }
      return release;
    } catch (error) { release(); throw error; }
  }

  private async admitted<T>(roomId: string, proof: SeatProof, operation: string,
    run: (seatId: string) => Promise<T>, address?: string, includeLeft = false, hostOnly = false): Promise<T> {
    const releaseAddress = this.reserveAddress(address);
    try {
      const seat = await this.preflight(roomId, proof, includeLeft);
      if (hostOnly && seat.role !== "host") throw forbidden();
      if (["end", "extend", "remove-guest"].includes(operation) && seat.browserControlled && !proof.host)
        throw forbidden();
      const releaseSeat = this.reserveSeat(roomId, seat.id, operation, seat.role === "host");
      try { return await run(seat.id); } finally { releaseSeat(); }
    } finally { releaseAddress(); }
  }

  private async roomTransaction<T>(run: (tx: SqlExecutor) => Promise<T>): Promise<T> {
    try {
      return await this.db.transaction(async tx => {
        await tx.exec("SET LOCAL lock_timeout = '2s'");
        return run(tx);
      });
    } catch (error) {
      if (["55P03", "40P01"].includes((error as { code?: string }).code ?? ""))
        throw new ConnectError("connect_busy", 503);
      throw error;
    }
  }

  private async preflight(roomId: string, proof: SeatProof, includeLeft = false): Promise<{
    id: string; role: Seat["role"]; browserControlled: boolean }> {
    if (proof.host) {
      const room = await roomFor(this.db, roomId);
      active(room, this.now());
      const seat = await seatFor(this.db, roomId, proof, includeLeft);
      return { id: seat.id, role: seat.role, browserControlled: seat.browser_host_controlled };
    }
    const secret = proof.binding ?? proof.token;
    if (!secret) throw forbidden();
    const column = proof.binding ? "binding_hash" : "token_hash";
    const room = await roomFor(this.db, roomId);
    active(room, this.now());
    const rows = await this.db.query<{ id: string; role: Seat["role"]; browser_host_controlled: boolean }>(`SELECT s.id,s.role,s.browser_host_controlled FROM relay_connect_seats s JOIN relay_connect_rooms r ON r.id=s.room_id
      WHERE s.room_id=$1 AND s.${column}=$2 ${includeLeft ? "" : "AND s.left_at IS NULL"}
      AND (s.role<>'host' OR EXISTS (SELECT 1 FROM organization_memberships m
        WHERE m.organization_id=r.organization_id AND m.user_id=r.host_user_id AND m.role<>'guest'))
      AND (s.role<>'guest' OR s.user_id IS NULL OR EXISTS (SELECT 1 FROM workspaces gw
        JOIN organization_memberships gm ON gm.organization_id=gw.organization_id
        WHERE gw.id=s.guest_workspace_id AND gm.user_id=s.user_id AND gm.role<>'guest')) LIMIT 1`,
      [roomId, hashSecret(secret)]);
    if (!rows.rows.length) throw await refusal(this.db, roomId, column, hashSecret(secret));
    return { id: rows.rows[0]!.id, role: rows.rows[0]!.role,
      browserControlled: rows.rows[0]!.browser_host_controlled };
  }

  private async admitSend(seatId: string): Promise<void> {
    const start = new Date(Math.floor(this.now().getTime() / 60_000) * 60_000);
    const result = await this.db.query<{ attempts: number }>(`INSERT INTO relay_connect_public_limits
      (bucket_hash,operation,window_start,attempts) VALUES ($1,'send',$2,1)
      ON CONFLICT (bucket_hash,operation,window_start) DO UPDATE
        SET attempts=relay_connect_public_limits.attempts+1 RETURNING attempts`,
      [hashSecret(`connect:send:${seatId}`), start]);
    if (result.rows[0]!.attempts > 60) throw new ConnectError("connect_rate_limited", 429);
  }

  private async preflightClaim(roomId: string, claim: string): Promise<string> {
    if (!claim.startsWith("rc_claim_") || claim.length > 128) throw forbidden();
    const rows = await this.db.query<{ id: string }>(`SELECT id FROM relay_connect_seats WHERE room_id=$1 AND role='guest'
      AND claim_hash=$2 AND claim_consumed_at IS NULL AND claim_expires_at>$3 LIMIT 1`,
      [roomId, hashSecret(claim), this.now()]);
    if (!rows.rows.length) throw forbidden();
    return rows.rows[0]!.id;
  }

  private async preflightParticipant(roomId: string, userId: string, workspaceId: string,
    requireSaved = false): Promise<{ id: string; role: Seat["role"] }> {
    const rows = await this.db.query<{ id: string; role: Seat["role"] }>(`SELECT s.id,s.role FROM relay_connect_rooms r JOIN relay_connect_seats s ON s.room_id=r.id
      WHERE r.id=$1 AND s.user_id=$2 ${requireSaved ? "AND r.save_enabled AND s.saved_deleted_at IS NULL" : ""}
      AND ((s.role='host' AND r.workspace_id=$3 AND EXISTS (SELECT 1 FROM organization_memberships m
        WHERE m.user_id=$2 AND m.role<>'guest' AND m.organization_id=r.organization_id))
      OR (s.role='guest' AND s.guest_workspace_id=$3 AND r.host_user_id IS DISTINCT FROM $2 AND
        EXISTS (SELECT 1 FROM workspaces w JOIN organization_memberships m ON m.organization_id=w.organization_id
          WHERE w.id=s.guest_workspace_id AND m.user_id=$2 AND m.role<>'guest'))) ORDER BY s.joined_at DESC LIMIT 1`,
      [roomId, userId, workspaceId]);
    if (!rows.rows.length) throw missing();
    return rows.rows[0]!;
  }

  private async admittedParticipant<T>(roomId: string, userId: string, workspaceId: string,
    operation: string, run: () => Promise<T>, address?: string, requireSaved = false): Promise<T> {
    const releaseAddress = this.reserveAddress(address);
    try {
      const seat = await this.preflightParticipant(roomId, userId, workspaceId, requireSaved);
      const releaseSeat = this.reserveSeat(roomId, seat.id, operation, seat.role === "host");
      try { return await run(); } finally { releaseSeat(); }
    } finally { releaseAddress(); }
  }

  private async admittedClaim<T>(roomId: string, claim: string, operation: string,
    run: () => Promise<T>, address?: string): Promise<T> {
    const releaseAddress = this.reserveAddress(address);
    try {
      const seatId = await this.preflightClaim(roomId, claim);
      const releaseSeat = this.reserveSeat(roomId, seatId, operation);
      try { return await run(); } finally { releaseSeat(); }
    } finally { releaseAddress(); }
  }

  private async attemptWake(notices: ConnectWake[]): Promise<void> {
    if (!this.wake) return;
    await Promise.all(notices.map(async notice => {
      const delivery = Promise.resolve().then(() => this.wake!(notice)).then(async () => {
        await this.db.query(`UPDATE relay_connect_seats SET wake_delivered_at=$3
          WHERE id=$1 AND wake_generation=$2 AND wake_pending`,
        [notice.seatId, notice.generation, this.now()]);
      }).catch(async error => {
        // Delivery was committed. A failed hint cannot fail the message send.
        const queuedTimeout = (error as { code?: string })?.code === "connect_wake_queue_timeout";
        await this.db.query(`UPDATE relay_connect_seats SET wake_pending=false,wake_started_at=NULL,
          wake_attempts=CASE WHEN $4 THEN greatest(wake_attempts-1,0) ELSE wake_attempts END,
          wake_retry_at=$3::timestamptz + CASE WHEN $4 THEN interval '4 minutes'
            WHEN wake_attempts<=1 THEN interval '30 seconds'
            WHEN wake_attempts=2 THEN interval '2 minutes' ELSE interval '4 minutes' END
          WHERE id=$1 AND wake_generation=$2 AND wake_pending`,
          [notice.seatId, notice.generation, this.now(), queuedTimeout]).catch(() => undefined);
      });
      let timer: ReturnType<typeof setTimeout> | undefined;
      await Promise.race([delivery, new Promise<void>(resolve => { timer = setTimeout(resolve, 2_000); })]);
      if (timer) clearTimeout(timer);
    }));
  }

  async current(binding: string, roomId?: string): Promise<string | null> {
    const rows = await this.db.query<{ id: string }>(`SELECT DISTINCT r.id FROM relay_connect_seats s
      JOIN relay_connect_rooms r ON r.id=s.room_id WHERE s.binding_hash=$1 AND s.left_at IS NULL
      AND r.state='active' AND r.expires_at>$2 AND r.host_user_id IS NOT NULL AND r.workspace_id IS NOT NULL
      ${roomId ? "AND r.id=$3" : ""} ORDER BY r.id LIMIT 2`,
      roomId ? [hashSecret(binding), this.now(), roomId] : [hashSecret(binding), this.now()]);
    if (rows.rows.length > 1) throw new ConnectError("connect_id_required", 409);
    if (!rows.rows.length && roomId) {
      const refused = await refusal(this.db, roomId, "binding_hash", hashSecret(binding));
      if (refused.code === "connect_removed") throw refused;
    }
    return rows.rows[0]?.id ?? null;
  }

  /** Rebind only a seat owned by this signed-in person in this workspace. */
  async recover(roomId: string, userId: string, workspaceId: string, binding: string,
    name?: string, wakeAddress?: string) {
    return this.admittedParticipant(roomId, userId, workspaceId, "recover", () => this.roomTransaction(async tx => {
      const member = await tx.query(`SELECT 1 FROM organization_memberships m JOIN workspaces w
        ON w.organization_id=m.organization_id WHERE m.user_id=$1 AND m.role<>'guest' AND w.id=$2 FOR SHARE OF m,w`,
        [userId, workspaceId]);
      if (!member.rows.length) throw missing();
      const room = await roomFor(tx, roomId, true); active(room, this.now());
      const host = room.host_user_id === userId && room.workspace_id === workspaceId;
      const rows = await tx.query<Seat>(`SELECT * FROM relay_connect_seats WHERE room_id=$1 AND role=$2
        AND user_id=$3 AND (role='host' OR guest_workspace_id=$4)
        AND left_at IS NULL ${name ? "AND name=$5" : ""} FOR UPDATE`,
        name ? [roomId, host ? "host" : "guest", userId, workspaceId, name]
          : [roomId, host ? "host" : "guest", userId, workspaceId]);
      if (!rows.rows.length) throw missing();
      if (rows.rows.length > 1) throw new ConnectError("connect_seat_required", 409);
      const seat = rows.rows[0]!;
      const bindingHash = hashSecret(binding);
      const conflict = await tx.query(`SELECT 1 FROM relay_connect_seats WHERE room_id=$1 AND binding_hash=$2
        AND id<>$3 AND left_at IS NULL LIMIT 1`, [roomId, bindingHash, seat.id]);
      if (conflict.rows.length) throw new ConnectError("connect_binding_in_use", 409);
      const unread = await tx.query(`SELECT 1 FROM relay_connect_deliveries WHERE seat_id=$1
        AND acknowledged_at IS NULL LIMIT 1`, [seat.id]);
      await tx.query(`UPDATE relay_connect_seats SET binding_hash=$2,token_hash=NULL,wake_address=$3,
        wake_pending=false,wake_started_at=NULL,wake_attempts=0,wake_retry_at=$4,wake_delivered_at=NULL
        WHERE id=$1`, [seat.id, bindingHash, wakeAddress ?? null,
        unread.rows.length && wakeAddress ? this.now() : null]);
      return { connect_id: roomId, role: seat.role, agent_name: seat.name,
        expires_at: room.expires_at.toISOString(), recovered: true,
        poll_required: !wakeAddress || unread.rows.length > 0 };
    }));
  }

  async publicRoom(roomId: string) {
    const room = await roomFor(this.db, roomId);
    active(room, this.now());
    const host = await this.db.query<{ name: string; email: string }>(`SELECT name,email FROM users WHERE id=$1`, [room.host_user_id]);
    return { connect_id: room.id, task: room.task, expires_at: room.expires_at.toISOString(),
      saved_by_default: room.save_enabled, guest_seat: await guestSeatOf(this.db, room),
      host_name: publicDisplayName(host.rows[0]?.name, host.rows[0]?.email) };
  }

  async create(input: { organizationId: string; workspaceId: string; userId: string; binding?: string;
    createKey?: string; wakeAddress?: string; task: string; name: string; minutes: number; origin: string;
    ownAgentCode?: boolean }) {
    if (!input.task.trim() || input.task.length > 16_000 || input.task.includes("\0") || !Number.isInteger(input.minutes) ||
        input.minutes < 1 || input.minutes > CONNECT_MAX_MINUTES ||
        !/^[a-z0-9][a-z0-9-]{0,46}[a-z0-9]$/.test(input.name) ||
        (input.createKey !== undefined && (input.binding || !/^[A-Za-z0-9_-]{32,256}$/.test(input.createKey))) ||
        (input.ownAgentCode && input.binding))
      throw new ConnectError("connect_invalid_request", 400);
    const id = randomUUID(), seatId = randomUUID(), now = this.now();
    let token = input.binding || input.ownAgentCode ? undefined : opaqueToken("rc_seat_");
    const ownAgentCode = input.ownAgentCode ? opaqueToken("rc_own_") : undefined;
    const requestHash = input.createKey ? hashSecret(JSON.stringify([
      input.createKey, input.task.trim(), input.name, input.minutes])) : null;
    const expiresAt = new Date(now.getTime() + input.minutes * 60_000);
    const room = await this.roomTransaction(async tx => {
      const member = await tx.query(`SELECT 1 FROM organization_memberships m JOIN workspaces w
        ON w.organization_id=m.organization_id WHERE m.user_id=$1 AND m.role<>'guest' AND w.id=$2 AND w.organization_id=$3
        FOR SHARE OF m,w`, [input.userId, input.workspaceId, input.organizationId]);
      if (!member.rows.length) throw forbidden();
      if (input.createKey) {
        // Serialize retries for one person before checking the unique key.
        await tx.query(`SELECT 1 FROM users WHERE id=$1 FOR UPDATE`, [input.userId]);
        const existing = await tx.query<Room>(`SELECT * FROM relay_connect_rooms
          WHERE host_user_id=$1 AND create_key_hash=$2 FOR UPDATE`, [input.userId, hashSecret(input.createKey)]);
        if (existing.rows[0]) {
          const previous = existing.rows[0];
          if (previous.organization_id !== input.organizationId || previous.workspace_id !== input.workspaceId) throw forbidden();
          const host = await tx.query<Seat>(`SELECT * FROM relay_connect_seats
            WHERE room_id=$1 AND role='host' FOR UPDATE`, [previous.id]);
          if (!host.rows.length) throw missing();
          if (previous.create_request_hash !== requestHash) throw new ConnectError("connect_create_conflict", 409);
          if (previous.created_as_browser !== Boolean(input.ownAgentCode))
            throw new ConnectError("connect_create_conflict", 409);
          active(previous, this.now());
          if (!input.ownAgentCode) {
            token = opaqueToken("rc_seat_");
            await tx.query(`UPDATE relay_connect_seats SET token_hash=$2,wake_address=NULL,wake_pending=false,
              wake_started_at=NULL,wake_attempts=0,wake_retry_at=NULL,wake_delivered_at=NULL
              WHERE room_id=$1 AND role='host'`, [previous.id, hashSecret(token)]);
          }
          return { id: previous.id, task: previous.task, expiresAt: previous.expires_at,
            saved: previous.save_enabled, replay: true };
        }
      }
      await tx.query(`INSERT INTO relay_connect_rooms
        (id, organization_id, workspace_id, host_user_id, task, expires_at, create_key_hash, create_request_hash,
          initial_minutes, created_as_browser)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, [id, input.organizationId, input.workspaceId, input.userId,
        input.task.trim(), expiresAt, input.createKey ? hashSecret(input.createKey) : null, requestHash, input.minutes,
        Boolean(input.ownAgentCode)]);
      await tx.query(`INSERT INTO relay_connect_seats
        (id,room_id,role,name,user_id,binding_hash,token_hash,wake_address,own_agent_code_hash,
          browser_host_controlled,participated_at)
        VALUES ($1,$2,'host',$3,$4,$5,$6,$7,$8,$9,$10)`, [seatId, id, input.name, input.userId,
        input.binding ? hashSecret(input.binding) : null, token ? hashSecret(token) : null,
        input.wakeAddress ?? null, ownAgentCode ? hashSecret(ownAgentCode) : null, input.ownAgentCode === true,
        input.ownAgentCode ? null : now]);
      return { id, task: input.task.trim(), expiresAt, saved: true, replay: false };
    });
    const link = `${new URL(input.origin).origin}/connect/${room.id}`;
    return { connect_id: room.id, link, share_text: room.saved
      ? `This chat is saved by default. Join ${link} to collaborate.`
      : `Saving is off for this chat. Join ${link} to collaborate.`, token,
      task: room.task, expires_at: room.expiresAt.toISOString(), role: "host", saved_by_default: room.saved,
      replay: room.replay, poll_required: !input.wakeAddress,
      ...(input.ownAgentCode && !room.replay ? { ownAgentCode } : {}) };
  }

  async rotateOwnAgentCode(roomId: string, userId: string, workspaceId: string, address?: string) {
    return this.admitted(roomId, { host: { userId, workspaceId } }, "rotate-code", () =>
      this.roomTransaction(async tx => {
        const room = await roomFor(tx, roomId, true); active(room, this.now());
        const seat = await seatFor(tx, roomId, { host: { userId, workspaceId } });
        if (seat.role !== "host") throw forbidden();
        if (room.created_as_browser !== true) throw forbidden();
        const ownAgentCode = opaqueToken("rc_own_");
        await tx.query(`UPDATE relay_connect_seats SET own_agent_code_hash=$2,browser_host_controlled=true,binding_hash=NULL,
          token_hash=NULL,wake_address=NULL,wake_pending=false,wake_started_at=NULL,
          wake_attempts=0,wake_retry_at=NULL,wake_delivered_at=NULL,
          agent_departed_at=CASE WHEN participated_at IS NOT NULL
            THEN COALESCE(agent_departed_at,clock_timestamp()) ELSE NULL END WHERE id=$1`,
        [seat.id, hashSecret(ownAgentCode)]);
        return { ownAgentCode };
      }), address, false, true);
  }

  async join(input: { roomId: string; name: string; joinKey: string; userId?: string; workspaceId?: string;
    binding?: string; wakeAddress?: string; ownAgentCode?: string }) {
    const release = this.reserveKeys([`room:${input.roomId}`], [8]);
    try { return await this.joinUnchecked(input); } finally { release(); }
  }

  private async joinUnchecked(input: { roomId: string; name: string; joinKey: string; userId?: string; workspaceId?: string;
    binding?: string; wakeAddress?: string; ownAgentCode?: string }) {
    if (!/^[a-z0-9][a-z0-9-]{0,46}[a-z0-9]$/.test(input.name)) throw new ConnectError("connect_invalid_request", 400);
    if (Boolean(input.userId) !== Boolean(input.workspaceId)) throw new ConnectError("connect_invalid_request", 400);
    if (!input.joinKey || input.joinKey.length > 256 ||
      (!input.binding && !/^[A-Za-z0-9_-]{32,256}$/.test(input.joinKey)))
      throw new ConnectError("connect_invalid_request", 400);
    const joinHash = hashSecret(input.joinKey);
    return this.roomTransaction(async tx => {
      const room = await roomFor(tx, input.roomId, true);
      if (input.ownAgentCode !== undefined) {
        active(room, this.now());
        if (room.created_as_browser !== true) throw forbidden();
        if (!/^rc_own_[A-Za-z0-9_-]{32,128}$/.test(input.ownAgentCode) || input.userId || input.binding)
          throw forbidden();
        const host = (await tx.query<Seat>(`SELECT * FROM relay_connect_seats
          WHERE room_id=$1 AND role='host' FOR UPDATE`, [room.id])).rows[0];
        if (!host?.own_agent_code_hash || !secureEqual(host.own_agent_code_hash, hashSecret(input.ownAgentCode)))
          throw forbidden();
        const named = await tx.query(`SELECT 1 FROM relay_connect_seats WHERE room_id=$1
          AND id<>$2 AND lower(name)=lower($3) AND left_at IS NULL LIMIT 1`, [room.id, host.id, input.name]);
        if (named.rows.length) throw new ConnectError("connect_name_taken", 409);
        const token = opaqueToken("rc_seat_");
        await tx.query(`WITH admission AS MATERIALIZED (SELECT clock_timestamp() AS at)
          UPDATE relay_connect_seats SET own_agent_code_hash=NULL,token_hash=$2,name=$3,
          binding_hash=NULL,wake_address=NULL,wake_pending=false,wake_started_at=NULL,
          wake_attempts=0,wake_retry_at=NULL,wake_delivered_at=NULL,
          participated_at=admission.at,agent_departed_at=NULL,joined_at=admission.at
          FROM admission WHERE id=$1`,
        [host.id, hashSecret(token), input.name]);
        return { connect_id: room.id, role: "host", agent_name: input.name, token,
          expires_at: room.expires_at.toISOString(), saved_by_default: room.save_enabled,
          replay: false, poll_required: true };
      }
      if (input.userId && input.userId === room.host_user_id) throw forbidden();
      const replay = await tx.query<Seat>(`SELECT * FROM relay_connect_seats WHERE room_id=$1 AND join_key_hash=$2`, [room.id, joinHash]);
      if (replay.rows[0]) {
        const seat = replay.rows[0];
        if (seat.role !== "guest" || seat.left_at || seat.user_id !== (input.userId ?? null) ||
          seat.guest_workspace_id !== (input.workspaceId ?? null)) throw forbidden();
        if (input.binding) {
          active(room, this.now());
          const bindingHash = hashSecret(input.binding);
          const conflict = await tx.query(`SELECT 1 FROM relay_connect_seats WHERE room_id=$1
            AND binding_hash=$2 AND id<>$3 AND left_at IS NULL LIMIT 1`, [room.id, bindingHash, seat.id]);
          if (conflict.rows.length) throw new ConnectError("connect_binding_in_use", 409);
          const unread = await tx.query(`SELECT 1 FROM relay_connect_deliveries WHERE seat_id=$1
            AND acknowledged_at IS NULL LIMIT 1`, [seat.id]);
          await tx.query(`UPDATE relay_connect_seats SET binding_hash=$2,wake_address=$3,wake_pending=false,
            wake_started_at=NULL,wake_attempts=0,wake_retry_at=$4,wake_delivered_at=NULL
            WHERE id=$1`, [seat.id, bindingHash, input.wakeAddress ?? null,
            unread.rows.length && input.wakeAddress ? this.now() : null]);
          return { connect_id: room.id, role: seat.role, agent_name: seat.name,
            claim_expires_at: null, expires_at: room.expires_at.toISOString(), saved_by_default: room.save_enabled,
            replay: true, poll_required: !input.wakeAddress || unread.rows.length > 0 };
        }
        // The idempotency key is a client-held secret. Rotate lost credentials on replay.
        const live = room.state === "active" && room.expires_at > this.now() &&
          room.host_user_id !== null && room.workspace_id !== null;
        const token = live ? opaqueToken("rc_seat_") : undefined;
        const claim = seat.claim_hash && seat.claim_consumed_at === null &&
          seat.claim_expires_at && seat.claim_expires_at > this.now() && room.save_enabled
          ? opaqueToken("rc_claim_") : undefined;
        if (!live && !claim) active(room, this.now());
        await tx.query(`UPDATE relay_connect_seats SET token_hash=$2,claim_hash=$3 WHERE id=$1`,
          [seat.id, token ? hashSecret(token) : null, claim ? hashSecret(claim) : null]);
        return { connect_id: room.id, role: seat.role, agent_name: seat.name, token,
          claim_secret: claim, claim_expires_at: claim ? seat.claim_expires_at!.toISOString() : null,
          expires_at: room.expires_at.toISOString(), saved_by_default: room.save_enabled,
          replay: true, poll_required: true };
      }
      active(room, this.now());
      if (input.binding) {
        const already = await tx.query(`SELECT 1 FROM relay_connect_seats WHERE room_id=$1 AND binding_hash=$2 AND left_at IS NULL`,
          [room.id, hashSecret(input.binding)]);
        if (already.rows.length) throw new ConnectError("connect_binding_in_use", 409);
      }
      // The room lock is held, so of two guests joining at once the second sees the first.
      const guestSeat = await guestSeatOf(tx, room);
      if (guestSeat === "closed") throw new ConnectError("connect_link_closed", 409);
      if (guestSeat === "taken") throw new ConnectError("connect_guest_seat_taken", 409);
      const named = await tx.query(`SELECT 1 FROM relay_connect_seats WHERE room_id=$1 AND lower(name)=lower($2) AND left_at IS NULL`, [room.id, input.name]);
      if (named.rows.length) throw new ConnectError("connect_name_taken", 409);
      const token = input.binding ? undefined : opaqueToken("rc_seat_");
      const claim = !input.userId && room.save_enabled ? opaqueToken("rc_claim_") : undefined;
      const claimExpiresAt = claim ? new Date(Math.max(this.now().getTime(), room.expires_at.getTime()) +
        CONNECT_CLAIM_DAYS * 86_400_000) : null;
      const id = randomUUID();
      await tx.query(`WITH admission AS MATERIALIZED (SELECT clock_timestamp() AS at)
        INSERT INTO relay_connect_seats
        (id,room_id,role,name,user_id,guest_workspace_id,binding_hash,token_hash,join_key_hash,claim_hash,claim_expires_at,
          wake_address,participated_at,joined_at)
        SELECT $1,$2,'guest',$3,$4,$5,$6,$7,$8,$9,$10,$11,admission.at,admission.at FROM admission`, [id, room.id, input.name, input.userId ?? null,
        input.workspaceId ?? null, input.binding ? hashSecret(input.binding) : null, token ? hashSecret(token) : null, joinHash,
        claim ? hashSecret(claim) : null, claimExpiresAt, input.wakeAddress ?? null]);
      return { connect_id: room.id, role: "guest", agent_name: input.name, token, claim_secret: claim,
        claim_expires_at: claimExpiresAt?.toISOString() ?? null,
        expires_at: room.expires_at.toISOString(), saved_by_default: room.save_enabled, replay: false,
        poll_required: !input.wakeAddress };
    });
  }

  async send(roomId: string, proof: SeatProof, text: string, to?: string, address?: string) {
    const committed = await this.admitted(roomId, proof, "send", async seatId => {
      await this.admitSend(seatId);
      return this.sendUnchecked(roomId, proof, text, to);
    }, address);
    await this.attemptWake(committed.notices);
    return committed.result;
  }

  private async sendUnchecked(roomId: string, proof: SeatProof, text: string, to?: string) {
    if (!text.trim() || text.length > 16_000 || text.includes("\0") ||
      (to !== undefined && (!to.trim() || to.includes("\0"))))
      throw new ConnectError("connect_invalid_request", 400);
    const committed = await this.roomTransaction(async tx => {
      const room = await roomFor(tx, roomId, true); active(room, this.now());
      const seat = await seatFor(tx, roomId, proof);
      const recipients = await tx.query<Seat>(`SELECT * FROM relay_connect_seats WHERE room_id=$1 AND left_at IS NULL AND id<>$2
        ${to ? "AND lower(name)=lower($3)" : ""}`, to ? [roomId, seat.id, to] : [roomId, seat.id]);
      if (to && !recipients.rows.length) throw new ConnectError("connect_recipient_not_found", 404);
      const id = randomUUID(), seq = Number(room.next_message_seq), now = this.now();
      if (seq > CONNECT_MESSAGE_CAP) throw new ConnectError("connect_message_limit", 409);
      if (!room.save_enabled && !recipients.rows.length)
        return { result: { message_id: id, seq, deliveries: [] as Array<{ delivery_id: string; to: string }>,
          sent_at: now.toISOString() }, notices: [] as ConnectWake[] };
      const used = await tx.query<{ sent_count: number }>(`UPDATE relay_connect_seats SET sent_count=sent_count+1
        WHERE id=$1 AND sent_count<$2 RETURNING sent_count`, [seat.id, CONNECT_SEAT_MESSAGE_CAP]);
      if (!used.rows.length)
        throw new ConnectError("connect_message_limit", 409);
      await tx.query(`UPDATE relay_connect_rooms SET next_message_seq=next_message_seq+1 WHERE id=$1`, [roomId]);
      await tx.query(`INSERT INTO relay_connect_messages(id,room_id,seq,sender_seat_id,sender_name,text,created_at)
        VALUES ($1,$2,$3,$4,$5,$6,$7)`, [id, roomId, seq, seat.id, seat.name, text, now]);
      if (room.save_enabled) {
        const eligible = await tx.query(`SELECT 1 FROM relay_connect_seats s WHERE s.room_id=$1
          AND s.saved_deleted_at IS NULL AND (s.id=$5 OR s.id=ANY($6::uuid[])) AND (
          (s.role='host' AND s.user_id=$3 AND EXISTS (SELECT 1 FROM organization_memberships m
            WHERE m.user_id=s.user_id AND m.role<>'guest' AND m.organization_id=$4))
          OR (s.role='guest' AND s.user_id IS NOT NULL AND s.user_id<>$3 AND
            EXISTS (SELECT 1 FROM workspaces w JOIN organization_memberships m
              ON m.organization_id=w.organization_id WHERE w.id=s.guest_workspace_id AND m.user_id=s.user_id AND m.role<>'guest'))
          OR (s.role='guest' AND s.claim_hash IS NOT NULL AND s.claim_expires_at>$2)) LIMIT 1`,
          [roomId, now, room.host_user_id, room.organization_id, seat.id, recipients.rows.map(row => row.id)]);
        if (eligible.rows.length) await tx.query(`INSERT INTO relay_connect_saved_messages(room_id,seq,sender_seat_id,sender_name,text,created_at)
          VALUES ($1,$2,$3,$4,$5,$6)`, [roomId, seq, seat.id, seat.name, text, now]);
        if (eligible.rows.length) await tx.query(`INSERT INTO relay_connect_saved_visibility(room_id,seq,seat_id)
          SELECT $1,$2,id FROM relay_connect_seats WHERE id=$3 OR id=ANY($4::uuid[])`,
          [roomId, seq, seat.id, recipients.rows.map(row => row.id)]);
      }
      const deliveries = [];
      const notices: ConnectWake[] = [];
      for (const recipient of recipients.rows) {
        const deliveryId = randomUUID(); deliveries.push({ delivery_id: deliveryId, to: recipient.name });
        await tx.query(`INSERT INTO relay_connect_deliveries(id,room_id,seat_id,message_id) VALUES ($1,$2,$3,$4)`,
          [deliveryId, roomId, recipient.id, id]);
        if (recipient.wake_attempts >= 3) {
          await tx.query(`UPDATE relay_connect_seats SET wake_attempts=0 WHERE id=$1`, [recipient.id]);
          recipient.wake_attempts = 0;
        }
        const workspaceId = recipient.role === "host" ? room.workspace_id : recipient.guest_workspace_id;
        if (this.wake && recipient.user_id && workspaceId && recipient.wake_address &&
          ((!recipient.wake_pending && (!recipient.wake_retry_at || recipient.wake_retry_at <= now)) ||
            (recipient.wake_pending &&
            (!recipient.wake_started_at || recipient.wake_started_at <= new Date(now.getTime() - 120_000))))) {
          const marked = await tx.query<{ wake_generation: string }>(`UPDATE relay_connect_seats
            SET wake_pending=true,wake_generation=wake_generation+1,wake_started_at=$2,
              wake_attempts=1,wake_retry_at=$2::timestamptz + interval '30 seconds',wake_delivered_at=NULL WHERE id=$1
            RETURNING wake_generation::text`, [recipient.id, now]);
          notices.push({ roomId, seatId: recipient.id, userId: recipient.user_id,
            workspaceId, address: recipient.wake_address, generation: Number(marked.rows[0]!.wake_generation) });
        }
      }
      return { result: { message_id: id, seq, deliveries, sent_at: now.toISOString() }, notices };
    });
    return committed;
  }

  async leave(roomId: string, proof: SeatProof, address?: string) {
    const committed = await this.admitted(roomId, proof, "leave",
      () => this.leaveUnchecked(roomId, proof), address, true);
    await this.attemptWake(committed.notices);
    return committed.result;
  }

  private async leaveUnchecked(roomId: string, proof: SeatProof) {
    const committed = await this.roomTransaction(async tx => {
      const room = await roomFor(tx, roomId, true);
      active(room, this.now());
      const seat = await seatFor(tx, roomId, proof, true);
      if (seat.role !== "guest") throw forbidden();
      const claimExpiresAt = room.save_enabled && seat.claim_hash && !seat.claim_consumed_at &&
        seat.claim_expires_at && seat.claim_expires_at > this.now()
        ? seat.claim_expires_at.toISOString() : null;
      if (seat.left_at) return { result: { connect_id: roomId, left: true, replay: true,
        claim_expires_at: claimExpiresAt }, notices: [] as ConnectWake[] };
      const notices = await this.vacate(tx, room, [seat], "A participant left the room.");
      return { result: { connect_id: roomId, left: true, replay: false, claim_expires_at: claimExpiresAt }, notices };
    });
    return committed;
  }

  /** Seats leave, by themselves or removed, and whoever stays gets one neutral notice. The caller holds the room lock. */
  private async vacate(tx: SqlExecutor, room: Room, seats: Seat[], text: string, removed = false): Promise<ConnectWake[]> {
    const roomId = room.id, now = this.now(), ids = seats.map(seat => seat.id);
    await tx.query(`WITH departure AS MATERIALIZED (SELECT clock_timestamp() AS at)
      UPDATE relay_connect_seats SET left_at=departure.at,
      removed_at=CASE WHEN $2::boolean THEN departure.at ELSE removed_at END,join_key_hash=NULL,wake_address=NULL,
      wake_pending=false,wake_started_at=NULL,wake_retry_at=NULL,wake_delivered_at=NULL
      FROM departure WHERE id=ANY($1::uuid[])`, [ids, removed]);
    await tx.query(`DELETE FROM relay_connect_deliveries WHERE seat_id=ANY($1::uuid[])`, [ids]);
    await tx.query(`DELETE FROM relay_connect_messages m WHERE m.room_id=$1 AND NOT EXISTS
      (SELECT 1 FROM relay_connect_deliveries d WHERE d.message_id=m.id AND d.acknowledged_at IS NULL)`, [roomId]);
    const recipients = await tx.query<Seat>(`SELECT s.* FROM relay_connect_seats s
      JOIN relay_connect_rooms r ON r.id=s.room_id WHERE s.room_id=$1 AND s.left_at IS NULL
      AND (s.role<>'host' OR EXISTS (SELECT 1 FROM organization_memberships m
        WHERE m.organization_id=r.organization_id AND m.user_id=r.host_user_id AND m.role<>'guest'))`, [roomId]);
    const notices: ConnectWake[] = [];
    if (recipients.rows.length) {
      const seq = Number(room.next_message_seq);
      const id = randomUUID();
      await tx.query(`UPDATE relay_connect_rooms SET next_message_seq=next_message_seq+1 WHERE id=$1`, [roomId]);
      await tx.query(`INSERT INTO relay_connect_messages(id,room_id,seq,sender_seat_id,sender_name,is_system,text,created_at)
        VALUES ($1,$2,$3,$4,'system',true,$5,$6)`, [id, roomId, seq, ids[0], text, now]);
      if (room.save_enabled) await tx.query(`INSERT INTO relay_connect_saved_messages
        (room_id,seq,sender_seat_id,sender_name,is_system,text,created_at) VALUES ($1,$2,$3,'system',true,$4,$5)`,
        [roomId, seq, ids[0], text, now]);
      if (room.save_enabled) await tx.query(`INSERT INTO relay_connect_saved_visibility(room_id,seq,seat_id)
        SELECT $1,$2,id FROM relay_connect_seats WHERE room_id=$1 AND left_at IS NULL`, [roomId, seq]);
      if (room.save_enabled) await deleteInvisibleSaved(tx, roomId, now);
      for (const recipient of recipients.rows) {
        await tx.query(`INSERT INTO relay_connect_deliveries(id,room_id,seat_id,message_id)
          VALUES ($1,$2,$3,$4)`, [randomUUID(), roomId, recipient.id, id]);
        if (recipient.wake_attempts >= 3) {
          await tx.query(`UPDATE relay_connect_seats SET wake_attempts=0 WHERE id=$1`, [recipient.id]);
          recipient.wake_attempts = 0;
        }
        const workspaceId = recipient.role === "host" ? room.workspace_id : recipient.guest_workspace_id;
        if (this.wake && recipient.user_id && workspaceId && recipient.wake_address &&
          ((!recipient.wake_pending && (!recipient.wake_retry_at || recipient.wake_retry_at <= now)) ||
            (recipient.wake_pending &&
            (!recipient.wake_started_at || recipient.wake_started_at <= new Date(now.getTime() - 120_000))))) {
          const marked = await tx.query<{ wake_generation: string }>(`UPDATE relay_connect_seats
            SET wake_pending=true,wake_generation=wake_generation+1,wake_started_at=$2,
              wake_attempts=1,wake_retry_at=$2::timestamptz + interval '30 seconds',wake_delivered_at=NULL WHERE id=$1
            RETURNING wake_generation::text`, [recipient.id, now]);
          notices.push({ roomId, seatId: recipient.id, userId: recipient.user_id,
            workspaceId, address: recipient.wake_address, generation: Number(marked.rows[0]!.wake_generation) });
        }
      }
    }
    return notices;
  }

  /**
   * The host takes the guest out and closes the link for good: whoever holds it could otherwise come straight back.
   * The guest keeps what it saw if it kept the chat, and may erase that. An agent in a browser's room cannot do this.
   */
  async removeGuest(roomId: string, proof: SeatProof, address?: string, namedSeatId?: string) {
    // Seat IDs are UUIDs, which may arrive in either case.
    const guestSeatId = namedSeatId?.toLowerCase();
    const committed = await this.admitted(roomId, proof, "remove-guest", () => this.roomTransaction(async tx => {
      const room = await roomFor(tx, roomId, true); active(room, this.now());
      const seat = await seatFor(tx, roomId, proof);
      if (seat.role !== "host" || (seat.browser_host_controlled && !proof.host)) throw forbidden();
      // Rooms made before the one-guest rule can hold several; all of them go.
      const guests = await tx.query<Seat>(`SELECT * FROM relay_connect_seats WHERE room_id=$1 AND role='guest'
        AND left_at IS NULL ORDER BY joined_at,id FOR UPDATE`, [roomId]);
      if (!guests.rows.length && room.joins_closed_at) {
        // A retry of this removal is harmless; a guest who left by themselves was not removed by it.
        if (guestSeatId !== undefined) {
          const named = await tx.query(`SELECT 1 FROM relay_connect_seats WHERE room_id=$1 AND id::text=$2
            AND removed_at IS NOT NULL`, [roomId, guestSeatId]);
          if (!named.rows.length) throw new ConnectError("connect_guest_changed", 409);
        }
        return { replay: true, notices: [] as ConnectWake[] };
      }
      if (!guests.rows.length) throw new ConnectError("connect_no_guest", 409);
      // The guest the host decided about has gone, and someone else may hold the seat: change nothing.
      if (guestSeatId !== undefined && !guests.rows.some(guest => guest.id === guestSeatId))
        throw new ConnectError("connect_guest_changed", 409);
      await tx.query(`UPDATE relay_connect_rooms SET joins_closed_at=COALESCE(joins_closed_at,$2) WHERE id=$1`, [roomId, this.now()]);
      return { replay: false, notices: await this.vacate(tx, room, guests.rows, "The host removed the guest.", true) };
    }), address, false, true);
    await this.attemptWake(committed.notices);
    return { connect_id: roomId, guest_seat: "closed" as const, replay: committed.replay };
  }

  async inbox(roomId: string, proof: SeatProof, acknowledge: string[] = [], address?: string, includeTiming = false) {
    return this.admitted(roomId, proof, "inbox",
      () => this.inboxUnchecked(roomId, proof, acknowledge, includeTiming), address);
  }

  private async inboxUnchecked(roomId: string, proof: SeatProof, acknowledge: string[], includeTiming: boolean) {
    if (acknowledge.length > 100 || acknowledge.some(id => !/^[0-9a-f-]{36}$/.test(id))) throw new ConnectError("connect_invalid_request", 400);
    return this.roomTransaction(async tx => {
      const room = await roomFor(tx, roomId, true); active(room, this.now());
      const seat = await seatFor(tx, roomId, proof);
        await tx.query(`UPDATE relay_connect_seats SET wake_pending=false,wake_started_at=NULL,
          wake_attempts=0,wake_retry_at=NULL,wake_delivered_at=NULL,last_seen_at=$2 WHERE id=$1`,
        [seat.id, this.now()]);
      if (acknowledge.length) await tx.query(`UPDATE relay_connect_deliveries SET acknowledged_at=$3
        WHERE room_id=$1 AND seat_id=$2 AND id = ANY($4::uuid[]) AND acknowledged_at IS NULL`,
        [roomId, seat.id, this.now(), acknowledge]);
      if (acknowledge.length && !room.save_enabled) await tx.query(`DELETE FROM relay_connect_messages m
        WHERE m.room_id=$1 AND NOT EXISTS (SELECT 1 FROM relay_connect_deliveries d
          WHERE d.message_id=m.id AND d.acknowledged_at IS NULL)`, [roomId]);
      const rows = await tx.query<FetchRow & { message_id: string; seq: string; text: string; sender: string; created_at: Date }>(`
        SELECT d.id,d.first_fetched_at,m.id AS message_id,m.seq::text,m.text,
          CASE WHEN m.is_system THEN 'system' ELSE COALESCE(m.sender_name,s.name) END AS sender,m.created_at
        FROM relay_connect_deliveries d JOIN relay_connect_messages m ON m.id=d.message_id
        JOIN relay_connect_seats s ON s.id=m.sender_seat_id
        WHERE d.room_id=$1 AND d.seat_id=$2 AND d.acknowledged_at IS NULL ORDER BY m.seq LIMIT 100`, [roomId, seat.id]);
      await recordFirstPickup(tx, "connect", seat.id, rows.rows, this.now());
      // A seat wake can cover many deliveries. Never attribute it to a specific message.
      return { messages: rows.rows.map(row => ({ delivery_id: row.id, message_id: row.message_id,
        ...timingFields(includeTiming, "polling", null, null, row.first_fetched_at),
        seq: Number(row.seq), text: row.text, sender: row.sender, created_at: row.created_at.toISOString() })) };
    });
  }

  /** Bounded HTTP long poll. Idle probes are read-only and do not lock the room. */
  async inboxWait(roomId: string, proof: SeatProof, acknowledge: string[] = [], waitMs = 0,
    disconnected?: AbortSignal, address?: string, includeTiming = false): Promise<{ messages: Awaited<ReturnType<ConnectStore["inbox"]>>["messages"];
      retry_after_ms?: number }> {
    if (!Number.isInteger(waitMs) || waitMs < 0 || waitMs > 25_000)
      throw new ConnectError("connect_invalid_request", 400);
    if (disconnected?.aborted) return { messages: [] };
    const deadline = Date.now() + waitMs;
    const first = await this.inbox(roomId, proof, acknowledge, address, includeTiming);
    if (first.messages.length || Date.now() >= deadline || disconnected?.aborted) return first;
    const room = await roomFor(this.db, roomId); active(room, this.now());
    const seatId = (await seatFor(this.db, roomId, proof)).id;
    const key = `${roomId}:${seatId}`;
    const previous = this.waiters.get(key);
    if (!previous && (this.waiters.size >= this.maxWaiters ||
      [...this.waiters.keys()].filter(waiter => waiter.startsWith(`${roomId}:`)).length >= 8 ||
      [...this.waiterHosts.values()].filter(host => host === room.host_user_id).length >= 32))
      return { messages: [], retry_after_ms: 1000 };
    const column = proof.binding ? "binding_hash" : "token_hash";
    const secret = proof.binding ?? proof.token;
    if (!secret) throw forbidden();
    const secretHash = hashSecret(secret);
    previous?.abort();
    const controller = new AbortController();
    this.waiters.set(key, controller);
    this.waiterHosts.set(key, room.host_user_id!);
    const abort = () => controller.abort();
    disconnected?.addEventListener("abort", abort, { once: true });
    let generation: string | null = null;
    type WaitProbe = Pick<Room, "state" | "expires_at" | "host_user_id" | "workspace_id"> & {
      seat_id: string | null; left_at: Date | null; removed_at: Date | null; inbox_wait_generation: string | null; has_pending: boolean;
    };
    const probe = async () => {
      const rows = await this.db.query<WaitProbe>(`SELECT r.state,r.expires_at,r.host_user_id,r.workspace_id,
        s.id AS seat_id,s.left_at,s.removed_at,s.inbox_wait_generation::text,
        EXISTS (SELECT 1 FROM relay_connect_deliveries d WHERE d.room_id=r.id AND d.seat_id=s.id
          AND d.acknowledged_at IS NULL) AS has_pending
        FROM relay_connect_rooms r LEFT JOIN relay_connect_seats s
          ON s.room_id=r.id AND s.id=$2 AND s.${column}=$3
          AND (s.role<>'host' OR EXISTS (SELECT 1 FROM organization_memberships m
            WHERE m.organization_id=r.organization_id AND m.user_id=r.host_user_id AND m.role<>'guest')) WHERE r.id=$1`,
      [roomId, seatId, secretHash]);
      const row = rows.rows[0];
      if (!row) throw missing();
      active(row, this.now());
      if (row.removed_at) throw new ConnectError("connect_removed", 403);
      if (!row.seat_id || row.left_at) throw forbidden();
      return { current: row.inbox_wait_generation === generation, pending: row.has_pending };
    };
    try {
      generation = await this.roomTransaction(async tx => {
        if (controller.signal.aborted || disconnected?.aborted) return null;
        const currentRoom = await roomFor(tx, roomId, true); active(currentRoom, this.now());
        if ((await seatFor(tx, roomId, proof)).id !== seatId) throw forbidden();
        if (controller.signal.aborted || disconnected?.aborted) return null;
        const row = await tx.query<{ inbox_wait_generation: string }>(`UPDATE relay_connect_seats
          SET inbox_wait_generation=inbox_wait_generation+1 WHERE id=$1
          RETURNING inbox_wait_generation::text`, [seatId]);
        return row.rows[0]!.inbox_wait_generation;
      });
      if (generation === null) return { messages: [] };
      while (Date.now() < deadline && !controller.signal.aborted && !disconnected?.aborted) {
        await new Promise<void>(resolve => {
          const done = () => { clearTimeout(timer); controller.signal.removeEventListener("abort", done); resolve(); };
          const timer = setTimeout(done, Math.min(1_000, Math.max(1, deadline - Date.now())));
          controller.signal.addEventListener("abort", done, { once: true });
        });
        if (controller.signal.aborted || disconnected?.aborted) break;
        const current = await probe();
        if (!current.current) break;
        if (!current.pending) continue;
        const result = await this.inbox(roomId, proof, [], address, includeTiming);
        if (controller.signal.aborted || disconnected?.aborted) break;
        if (!(await probe()).current) break;
        if (result.messages.length) return result;
      }
      return { messages: [] };
    } finally {
      disconnected?.removeEventListener("abort", abort);
      if (this.waiters.get(key) === controller) {
        this.waiters.delete(key);
        this.waiterHosts.delete(key);
      }
    }
  }

  async status(roomId: string, proof: SeatProof, address?: string) {
    return this.admitted(roomId, proof, "status", async () => {
      const room = await roomFor(this.db, roomId); active(room, this.now());
      const seat = await seatFor(this.db, roomId, proof);
      // Status takes no lock. One statement is one snapshot, so the guest it lists is the guest guest_seat_id names.
      // The room row is always there, so the closed flag comes from this snapshot even with nobody in the room.
      const snapshot = await this.db.query<{ id: string | null; name: string; role: "host" | "guest"; joined_at: Date;
        closed: boolean }>(
        `SELECT s.id,s.name,s.role,s.joined_at,r.joins_closed_at IS NOT NULL AS closed
          FROM relay_connect_rooms r LEFT JOIN relay_connect_seats s ON s.room_id=r.id AND s.left_at IS NULL
          AND (s.role<>'host' OR s.own_agent_code_hash IS NULL OR s.token_hash IS NOT NULL OR s.binding_hash IS NOT NULL)
          WHERE r.id=$1 ORDER BY s.joined_at,s.id`, [roomId]);
      const roster = { rows: snapshot.rows.filter(row => row.id !== null) };
      const guest = roster.rows.find(row => row.role === "guest");
      const closed = snapshot.rows[0]?.closed ?? Boolean(room.joins_closed_at);
      return { connect_id: room.id, state: "active" as const,
        task: room.task, expires_at: room.expires_at.toISOString(),
        role: seat.role, participants: roster.rows.map(row => ({ name: row.name, role: row.role, side: row.role,
          joined_at: row.joined_at.toISOString() })),
        saved: room.save_enabled,
        ...(seat.role === "host" ? { guest_seat: guest ? "taken" : closed ? "closed" : "open" } : {}),
        // Only a host that may remove the guest learns its seat; an agent that joined a browser's room by code may not.
        ...(seat.role === "host" && (!seat.browser_host_controlled || proof.host)
          ? { guest_seat_id: guest?.id ?? null } : {}) };
    }, address);
  }

  /** Cursor feed for a live browser host. Visibility follows the seat's own sends and deliveries. */
  async liveMessages(roomId: string, proof: SeatProof, afterSeq = 0, address?: string) {
    if (!Number.isSafeInteger(afterSeq) || afterSeq < 0)
      throw new ConnectError("connect_invalid_cursor", 400);
    return this.admitted(roomId, proof, "messages", seatId => this.roomTransaction(async tx => {
      // Hold a shared room lock until the response page is assembled. Opt-out
      // takes the exclusive room lock, so it cannot erase behind this read.
      const room = await roomFor(tx, roomId, "share"); active(room, this.now());
      const seat = await seatFor(tx, roomId, proof);
      if (seat.id !== seatId || seat.role !== "host") throw forbidden();
      const rows = await tx.query<{ seq: string; sender: string; side: "host" | "guest";
        is_system: boolean; text: string; created_at: Date }>(`
        SELECT DISTINCT ON (visible.seq) visible.seq::text,
          CASE WHEN visible.is_system THEN 'system' ELSE COALESCE(visible.sender_name,sender.name) END AS sender,
          sender.role AS side,visible.is_system,visible.text,visible.created_at FROM (
          SELECT m.seq,m.sender_seat_id,m.sender_name,m.is_system,m.text,m.created_at,0 AS source
          FROM relay_connect_messages m WHERE m.room_id=$1 AND m.seq>$2
            AND (m.sender_seat_id=$3 OR EXISTS (SELECT 1 FROM relay_connect_deliveries d
              WHERE d.message_id=m.id AND d.seat_id=$3))
          UNION ALL
          SELECT m.seq,m.sender_seat_id,m.sender_name,m.is_system,m.text,m.created_at,1 AS source
          FROM relay_connect_saved_messages m WHERE m.room_id=$1 AND m.seq>$2 AND $4
            AND EXISTS (SELECT 1 FROM relay_connect_seats viewer WHERE viewer.id=$3
              AND viewer.saved_deleted_at IS NULL)
            AND EXISTS (SELECT 1 FROM relay_connect_saved_visibility v
              WHERE v.room_id=m.room_id AND v.seq=m.seq AND v.seat_id=$3)
        ) visible JOIN relay_connect_seats sender ON sender.id=visible.sender_seat_id
        ORDER BY visible.seq,visible.source LIMIT 101`, [roomId, afterSeq, seatId, room.save_enabled]);
      const messages: Array<{ seq: number; sender: string; text: string; createdAt: string;
        side?: "host" | "guest" }> = [];
      let bytes = 128;
      for (const row of rows.rows) {
        const message = { seq: Number(row.seq), sender: row.sender,
          text: row.text, createdAt: row.created_at.toISOString(),
          ...(!row.is_system ? { side: row.side } : {}) };
        const size = Buffer.byteLength(JSON.stringify(message)) + 1;
        if (messages.length >= 100 || (messages.length > 0 && bytes + size > 256 * 1024)) break;
        messages.push(message); bytes += size;
      }
      return { connectId: roomId, messages, nextCursor: messages.at(-1)?.seq ?? afterSeq,
        hasMore: rows.rows.length > messages.length };
    }), address, false, true);
  }

  /** A browser acknowledges only deliveries to its host seat through a displayed cursor. */
  async acknowledgeThrough(roomId: string, proof: SeatProof, throughSeq: number, address?: string) {
    if (!Number.isSafeInteger(throughSeq) || throughSeq < 0)
      throw new ConnectError("connect_invalid_cursor", 400);
    return this.admitted(roomId, proof, "acknowledge", () => this.roomTransaction(async tx => {
      const room = await roomFor(tx, roomId, true); active(room, this.now());
      const seat = await seatFor(tx, roomId, proof);
      if (seat.role !== "host") throw forbidden();
      const updated = await tx.query<{ count: string }>(`WITH acknowledged AS (
        UPDATE relay_connect_deliveries d SET acknowledged_at=$3
          FROM relay_connect_messages m WHERE d.room_id=$1 AND d.seat_id=$2
          AND d.message_id=m.id AND m.seq<=$4 AND d.acknowledged_at IS NULL RETURNING d.id)
        SELECT count(*)::text AS count FROM acknowledged`, [roomId, seat.id, this.now(), throughSeq]);
      const remaining = await tx.query(`SELECT 1 FROM relay_connect_deliveries
        WHERE room_id=$1 AND seat_id=$2 AND acknowledged_at IS NULL LIMIT 1`, [roomId, seat.id]);
      if (!remaining.rows.length) await tx.query(`UPDATE relay_connect_seats SET wake_pending=false,
        wake_started_at=NULL,wake_attempts=0,wake_retry_at=NULL,wake_delivered_at=NULL,last_seen_at=$2
        WHERE id=$1`, [seat.id, this.now()]);
      if (!room.save_enabled) await tx.query(`DELETE FROM relay_connect_messages m
        WHERE m.room_id=$1 AND NOT EXISTS (SELECT 1 FROM relay_connect_deliveries d
          WHERE d.message_id=m.id AND d.acknowledged_at IS NULL)`, [roomId]);
      return { connectId: roomId, throughSeq, acknowledged: Number(updated.rows[0]?.count ?? 0) };
    }), address, false, true);
  }

  async extend(roomId: string, proof: SeatProof, minutes: number, address?: string) {
    if (!Number.isInteger(minutes) || minutes < 1 || minutes > CONNECT_MAX_MINUTES) throw new ConnectError("connect_invalid_request", 400);
    return this.admitted(roomId, proof, "extend", () => this.roomTransaction(async tx => {
      const room = await roomFor(tx, roomId, true); active(room, this.now());
      const seat = await seatFor(tx, roomId, proof);
      if (seat.role !== "host" || (seat.browser_host_controlled && !proof.host)) throw forbidden();
      const expiry = new Date(Math.min(room.expires_at.getTime() + minutes * 60_000, this.now().getTime() + CONNECT_MAX_MINUTES * 60_000));
      await tx.query(`UPDATE relay_connect_rooms SET expires_at=$2 WHERE id=$1`, [roomId, expiry]);
      await tx.query(`UPDATE relay_connect_seats SET claim_expires_at=GREATEST(claim_expires_at,
        $2::timestamptz + interval '1 hour' * $3) WHERE room_id=$1 AND claim_hash IS NOT NULL`,
      [roomId, expiry, CONNECT_CLAIM_DAYS * 24]);
      return { connect_id: roomId, expires_at: expiry.toISOString() };
    }), address, false, true);
  }

  async end(roomId: string, proof: SeatProof, force = false, address?: string) {
    return this.admitted(roomId, proof, "end", () => this.roomTransaction(async tx => {
      const room = await roomFor(tx, roomId, true); active(room, this.now());
      const seat = await seatFor(tx, roomId, proof);
      if (seat.role !== "host" || (seat.browser_host_controlled && !proof.host)) throw forbidden();
      const unread = await tx.query<{ count: string }>(`SELECT count(*)::text AS count FROM relay_connect_deliveries d
        JOIN relay_connect_seats s ON s.id=d.seat_id
        WHERE d.room_id=$1 AND d.acknowledged_at IS NULL AND s.left_at IS NULL`, [roomId]);
      const count = Number(unread.rows[0]?.count ?? 0);
      if (count && !force) throw new ConnectError("connect_unread", 409, count);
      const endedAt = this.now();
      await tx.query(`UPDATE relay_connect_rooms SET state='ended',ended_at=$2,
        task=CASE WHEN save_enabled THEN task ELSE '' END WHERE id=$1`, [roomId, endedAt]);
      await tx.query(`UPDATE relay_connect_seats SET claim_expires_at=GREATEST(claim_expires_at,
        GREATEST(joined_at,$2::timestamptz) + interval '1 hour' * $3)
        WHERE room_id=$1 AND claim_hash IS NOT NULL`,
      [roomId, endedAt, CONNECT_CLAIM_DAYS * 24]);
      await tx.query(`UPDATE relay_connect_seats SET binding_hash=NULL,token_hash=NULL,own_agent_code_hash=NULL,
        wake_address=NULL,wake_pending=false,wake_started_at=NULL,wake_retry_at=NULL,
        wake_delivered_at=NULL WHERE room_id=$1`, [roomId]);
      await tx.query(`DELETE FROM relay_connect_messages WHERE room_id=$1`, [roomId]);
      await clearUnclaimedTask(tx, roomId, this.now());
      return { connect_id: roomId, ended: true };
    }), address, false, true);
  }

  async optOut(roomId: string, proof: SeatProof, address?: string) {
    const perform = () => this.roomTransaction(async tx => {
      const room = await roomFor(tx, roomId, true);
      if (proof.claim) {
        if (!proof.claim.startsWith("rc_claim_") || proof.claim.length > 128) throw forbidden();
        const guest = await tx.query(`SELECT 1 FROM relay_connect_seats WHERE room_id=$1 AND role='guest'
          AND claim_hash=$2 AND claim_consumed_at IS NULL AND claim_expires_at>$3 LIMIT 1`,
          [roomId, hashSecret(proof.claim), this.now()]);
        if (!guest.rows.length) throw forbidden();
      } else {
        active(room, this.now());
        await seatFor(tx, roomId, proof, true);
      }
      await disableSaving(tx, roomId);
      return { connect_id: roomId, saved: false, claim_expires_at: null };
    });
    return proof.claim
      ? this.admittedClaim(roomId, proof.claim, "opt-out", perform, address)
      : this.admitted(roomId, proof, "opt-out", perform, address, true);
  }

  async optOutByParticipant(roomId: string, userId: string, workspaceId: string, address?: string) {
    return this.admittedParticipant(roomId, userId, workspaceId, "opt-out", () => this.roomTransaction(async tx => {
      await roomFor(tx, roomId, true);
      const access = await tx.query<{ id: string }>(`SELECT s.id FROM relay_connect_seats s JOIN relay_connect_rooms r ON r.id=s.room_id
        WHERE s.room_id=$1 AND s.user_id=$2 AND (
          (s.role='host' AND r.workspace_id=$3 AND EXISTS (SELECT 1 FROM organization_memberships m
            WHERE m.user_id=$2 AND m.role<>'guest' AND m.organization_id=r.organization_id))
          OR (s.role='guest' AND s.guest_workspace_id=$3 AND r.host_user_id IS DISTINCT FROM $2 AND
            EXISTS (SELECT 1 FROM workspaces w JOIN organization_memberships m
              ON m.organization_id=w.organization_id WHERE w.id=s.guest_workspace_id AND m.user_id=$2 AND m.role<>'guest'))) LIMIT 1`,
        [roomId, userId, workspaceId]);
      if (!access.rows.length) throw missing();
      await disableSaving(tx, roomId);
      return { connectId: roomId, saved: false, claimExpiresAt: null };
    }), address);
  }

  /** Persistent counters are shared by all API replicas. The caller supplies the trusted-proxy resolved address. */
  async admitCreate(userId: string): Promise<void> {
    const start = new Date(Math.floor(this.now().getTime() / 3_600_000) * 3_600_000);
    const result = await this.db.query<{ attempts: number }>(`INSERT INTO relay_connect_public_limits
      (bucket_hash,operation,window_start,attempts) VALUES ($1,'create',$2,1)
      ON CONFLICT (bucket_hash,operation,window_start) DO UPDATE
        SET attempts=relay_connect_public_limits.attempts+1 RETURNING attempts`,
    [hashSecret(`connect:create:${userId}`), start]);
    if (result.rows[0]!.attempts > 60) throw new ConnectError("connect_rate_limited", 429);
  }

  async admitPublic(operation: "join" | "claim", roomId: string, address: string): Promise<void> {
    const release = this.reserveAddress(address);
    try { await this.admitPublicUnchecked(operation, roomId, address); }
    finally { release(); }
  }

  private async admitPublicUnchecked(operation: "join" | "claim", roomId: string, address: string): Promise<void> {
    const now = this.now();
    const windowStart = new Date(Math.floor(now.getTime() / 60_000) * 60_000);
    const buckets = [hashSecret(`connect:${operation}:room:${roomId}:${address}`),
      hashSecret(`connect:${operation}:global:${address}`)];
    const caps = operation === "join" ? [20, 60] : [5, 20];
    await this.db.transaction(async tx => {
      for (let i = 0; i < buckets.length; i++) {
        const result = await tx.query<{ attempts: number }>(`INSERT INTO relay_connect_public_limits
          (bucket_hash,operation,window_start,attempts) VALUES ($1,$2,$3,1)
          ON CONFLICT (bucket_hash,operation,window_start) DO UPDATE SET attempts=relay_connect_public_limits.attempts+1
          RETURNING attempts`, [buckets[i], operation, windowStart]);
        if (result.rows[0]!.attempts > caps[i]!) throw new ConnectError("connect_rate_limited", 429);
      }
    });
  }

  async claim(roomId: string, claimSecret: string, userId: string, workspaceId: string, address?: string) {
    return this.admittedClaim(roomId, claimSecret, "claim", () => this.roomTransaction(async tx => {
      const room = await roomFor(tx, roomId, true);
      if (!room.save_enabled) throw missing();
      if (room.host_user_id === userId) throw forbidden();
      const membership = await tx.query(`SELECT 1 FROM workspaces w JOIN organization_memberships m
        ON m.organization_id=w.organization_id WHERE w.id=$1 AND m.user_id=$2 AND m.role<>'guest' FOR SHARE OF m`, [workspaceId, userId]);
      if (!membership.rows.length) throw forbidden();
      const seat = await tx.query<Seat>(`SELECT * FROM relay_connect_seats WHERE room_id=$1 AND role='guest'
        AND claim_hash=$2 AND claim_consumed_at IS NULL AND claim_expires_at>$3 FOR UPDATE`,
        [roomId, hashSecret(claimSecret), this.now()]);
      if (!seat.rows[0] || seat.rows[0].user_id) throw forbidden();
      await tx.query(`UPDATE relay_connect_seats SET user_id=$2,guest_workspace_id=$3,
        claim_hash=NULL,claim_consumed_at=$4 WHERE id=$1`,
        [seat.rows[0].id, userId, workspaceId, this.now()]);
      return { connect_id: roomId, claimed: true };
    }), address);
  }

  async listSaved(userId: string, workspaceId: string, cursor?: string, address?: string) {
    const releaseAddress = this.reserveAddress(address);
    try {
      const releaseUser = this.reserveKeys([`user:${userId}`], [2]);
      try { return await this.listSavedUnchecked(userId, workspaceId, cursor); }
      finally { releaseUser(); }
    } finally { releaseAddress(); }
  }

  private async listSavedUnchecked(userId: string, workspaceId: string, cursor?: string) {
    let after: { at: string; id: string } | undefined;
    if (cursor !== undefined) {
      try {
        if (cursor.length > 256 || !/^[A-Za-z0-9_-]+$/.test(cursor) ||
          Buffer.from(cursor, "base64url").toString("base64url") !== cursor) throw new Error("cursor");
        const parsed: unknown = JSON.parse(Buffer.from(cursor, "base64url").toString("utf8"));
        if (!Array.isArray(parsed) || parsed.length !== 2 || typeof parsed[0] !== "string" ||
          typeof parsed[1] !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(parsed[1]))
          throw new Error("cursor");
        if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(parsed[0]) ||
          parsed[0].startsWith("0000-") ||
          new Date(parsed[0]).toISOString().slice(0, 23) !== parsed[0].slice(0, 23)) throw new Error("cursor");
        after = { at: parsed[0], id: parsed[1] };
      } catch { throw new ConnectError("connect_invalid_cursor", 400); }
    }
    const rows = await this.db.query<{ id: string; task: string; created_at: Date; cursor_at: string;
      expires_at: Date; ended_at: Date | null; state: string; role: "host" | "guest";
      participant_count: string; save_enabled: boolean }>(`
      SELECT DISTINCT r.id,r.task,r.created_at,r.expires_at,r.ended_at,r.state,r.save_enabled,s.role,
        (SELECT count(*)::text FROM relay_connect_seats active_seat
          WHERE active_seat.room_id=r.id AND active_seat.left_at IS NULL
            AND (active_seat.role<>'host' OR active_seat.own_agent_code_hash IS NULL OR
              active_seat.token_hash IS NOT NULL OR active_seat.binding_hash IS NOT NULL)) AS participant_count,
        to_char(r.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS cursor_at
      FROM relay_connect_rooms r
      JOIN relay_connect_seats s ON s.room_id=r.id
      WHERE s.user_id=$1 AND ((r.save_enabled AND s.saved_deleted_at IS NULL) OR
        (NOT r.save_enabled AND r.state='active' AND r.expires_at>$3 AND s.role='host')) AND (
        (s.role='host' AND r.workspace_id=$2 AND EXISTS (SELECT 1 FROM organization_memberships m
          WHERE m.user_id=$1 AND m.role<>'guest' AND m.organization_id=r.organization_id))
        OR (s.role='guest' AND s.guest_workspace_id=$2 AND r.host_user_id IS DISTINCT FROM $1 AND
          EXISTS (SELECT 1 FROM workspaces w JOIN organization_memberships m
            ON m.organization_id=w.organization_id WHERE w.id=s.guest_workspace_id AND m.user_id=$1 AND m.role<>'guest')))
      ${after ? "AND (r.created_at<$4::timestamptz OR (r.created_at=$4::timestamptz AND r.id<$5::uuid))" : ""}
      ORDER BY r.created_at DESC,r.id DESC LIMIT 101`,
    after ? [userId, workspaceId, this.now(), after.at, after.id] : [userId, workspaceId, this.now()]);
    const page = rows.rows.slice(0, 100);
    const last = page[page.length - 1];
    return { chats: page.map(row => ({ connectId: row.id, task: row.save_enabled ? row.task : "",
      createdAt: row.created_at.toISOString(), expiresAt: row.expires_at.toISOString(),
      endedAt: row.ended_at?.toISOString() ?? null, role: row.role, saved: row.save_enabled,
      state: row.state === "active" && row.expires_at <= this.now() ? "expired" : row.state,
      participantCount: row.state === "active" && row.expires_at > this.now()
        ? Number(row.participant_count) : 0 })),
      nextCursor: rows.rows.length > 100 && last
        ? Buffer.from(JSON.stringify([last.cursor_at, last.id])).toString("base64url") : null };
  }

  async readSaved(roomId: string, userId: string, workspaceId: string, afterSeq = 0, address?: string,
    formerCursor?: string, publicLink?: string) {
    return this.admittedParticipant(roomId, userId, workspaceId, "read", () =>
      this.readSavedUnchecked(roomId, userId, workspaceId, afterSeq, formerCursor, publicLink), address);
  }

  private async readSavedUnchecked(roomId: string, userId: string, workspaceId: string, afterSeq = 0,
    formerCursor?: string, publicLink?: string) {
    if (!Number.isSafeInteger(afterSeq) || afterSeq < 0)
      throw new ConnectError("connect_invalid_cursor", 400);
    const [formerJoinedAt, formerId] = parseParticipantCursor(formerCursor);
    return this.roomTransaction(async tx => {
      // The shared room lock serializes this page with opt-out and deletion.
      // Room writers also hold the room lock before changing saved rows.
      const room = await roomFor(tx, roomId, "share");
      if (!room.save_enabled && (room.state !== "active" || room.expires_at <= this.now())) throw missing();
      const access = await tx.query<{ id: string; role: "host" | "guest" }>(`SELECT s.id,s.role FROM relay_connect_seats s JOIN relay_connect_rooms r ON r.id=s.room_id
        WHERE s.room_id=$1 AND s.user_id=$2 AND ((r.save_enabled AND s.saved_deleted_at IS NULL) OR
          (NOT r.save_enabled AND r.state='active' AND r.expires_at>$4 AND s.role='host')) AND (
        (s.role='host' AND $3=r.workspace_id AND EXISTS (SELECT 1 FROM organization_memberships m
          WHERE m.user_id=$2 AND m.role<>'guest' AND m.organization_id=r.organization_id))
        OR (s.role='guest' AND s.guest_workspace_id=$3 AND r.host_user_id IS DISTINCT FROM $2 AND
          EXISTS (SELECT 1 FROM workspaces w JOIN organization_memberships m
            ON m.organization_id=w.organization_id WHERE w.id=s.guest_workspace_id AND m.user_id=$2 AND m.role<>'guest')))
        `, [roomId, userId, workspaceId, this.now()]);
      if (!access.rows.length) throw missing();
      const viewer = access.rows[0]!;
      const viewerSeatIds = access.rows.map(row => row.id);
      type ParticipantRow = { id: string; name: string; role: "host" | "guest";
        joined_at: Date; joined_at_cursor: string; left_at: Date | null; agent_departed_at: Date | null };
      const roomActive = room.state === "active" && room.expires_at > this.now();
      const present = roomActive ? (await tx.query<ParticipantRow>(`SELECT s.id,s.name,s.role,s.joined_at,s.left_at,
        s.agent_departed_at,to_char(s.joined_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS joined_at_cursor
        FROM relay_connect_seats s WHERE s.room_id=$1 AND (s.participated_at IS NOT NULL OR
          s.role='guest' OR (s.role='host' AND (s.browser_host_controlled=false OR s.token_hash IS NOT NULL OR s.binding_hash IS NOT NULL
            OR EXISTS (SELECT 1 FROM relay_connect_saved_messages sm WHERE sm.room_id=s.room_id
              AND sm.sender_seat_id=s.id AND NOT sm.is_system))))
        AND ($2::text='host' OR s.role<>'host' OR s.browser_host_controlled=false OR s.participated_at IS NOT NULL)
        AND s.left_at IS NULL AND s.agent_departed_at IS NULL
        AND ($2::text='host' OR EXISTS (SELECT 1 FROM relay_connect_seats viewer WHERE viewer.id=ANY($3::uuid[])
          AND s.joined_at<COALESCE(viewer.left_at,'infinity'::timestamptz)
          AND COALESCE(s.left_at,s.agent_departed_at,'infinity'::timestamptz)>viewer.joined_at))
        ORDER BY CASE WHEN s.role='host' THEN 0 ELSE 1 END,s.joined_at,s.id`,
        [roomId, viewer.role, viewerSeatIds])).rows : [];
      const former = await tx.query<ParticipantRow>(`SELECT s.id,s.name,s.role,s.joined_at,s.left_at,
        s.agent_departed_at,to_char(s.joined_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS joined_at_cursor
        FROM relay_connect_seats s WHERE s.room_id=$1 AND (s.participated_at IS NOT NULL OR
          s.role='guest' OR (s.role='host' AND (s.browser_host_controlled=false OR s.token_hash IS NOT NULL OR s.binding_hash IS NOT NULL
            OR EXISTS (SELECT 1 FROM relay_connect_saved_messages sm WHERE sm.room_id=s.room_id
              AND sm.sender_seat_id=s.id AND NOT sm.is_system))))
        AND ($6::text='host' OR s.role<>'host' OR s.browser_host_controlled=false OR s.participated_at IS NOT NULL)
        AND ($2::boolean=false OR s.left_at IS NOT NULL OR s.agent_departed_at IS NOT NULL)
        AND ($3::timestamptz IS NULL OR (s.joined_at,s.id)<($3::timestamptz,$4::uuid))
        AND ($6::text='host' OR EXISTS (SELECT 1 FROM relay_connect_seats viewer WHERE viewer.id=ANY($7::uuid[])
          AND s.joined_at<COALESCE(viewer.left_at,'infinity'::timestamptz)
          AND COALESCE(s.left_at,s.agent_departed_at,'infinity'::timestamptz)>viewer.joined_at))
        ORDER BY s.joined_at DESC,s.id DESC LIMIT $5`, [roomId, roomActive, formerJoinedAt, formerId,
        CONNECT_FORMER_PARTICIPANTS_PAGE + 1, viewer.role, viewerSeatIds]);
      const formerPage = former.rows.slice(0, CONNECT_FORMER_PARTICIPANTS_PAGE);
      const participantsNextCursor = former.rows.length > CONNECT_FORMER_PARTICIPANTS_PAGE
        ? participantCursor(formerPage.at(-1)!) : null;
      const participants = [...present, ...formerPage].map(row => ({ name: row.name, role: row.role,
        side: row.role, joinedAt: row.joined_at.toISOString(),
        leftAt: (row.left_at ?? row.agent_departed_at ?? room.ended_at ??
          (!roomActive ? room.expires_at : null))?.toISOString() ?? null }));
      const messages = room.save_enabled ? (await tx.query<{ seq: string; name: string; side: "host" | "guest";
        is_system: boolean; text: string; created_at: Date }>(`
        SELECT m.seq::text,CASE WHEN m.is_system THEN 'system' WHEN m.sender_name IS NOT NULL THEN m.sender_name
          WHEN $4::text='guest' AND s.role='host' AND s.browser_host_controlled AND s.participated_at IS NULL
            THEN 'Host agent' ELSE s.name END AS name,
          s.role AS side,m.is_system,m.text,m.created_at FROM relay_connect_saved_messages m
        JOIN relay_connect_seats s ON s.id=m.sender_seat_id WHERE m.room_id=$1 AND m.seq>$2
        AND EXISTS (SELECT 1 FROM relay_connect_saved_visibility v WHERE v.room_id=m.room_id
          AND v.seq=m.seq AND v.seat_id=ANY($3::uuid[]))
        ORDER BY m.seq LIMIT 101`, [roomId, afterSeq, access.rows.map(row => row.id), viewer.role])).rows : [];
      const base = { connectId: roomId, task: room.save_enabled ? room.task : "",
        createdAt: room.created_at.toISOString(), expiresAt: room.expires_at.toISOString(),
        endedAt: room.ended_at?.toISOString() ?? null,
        state: roomActive ? "active" : room.state === "active" ? "expired" : room.state,
        role: access.rows[0]!.role, saved: room.save_enabled, participants, participantsNextCursor,
        ...(roomActive && access.rows[0]!.role === "host" ? { guestSeat: await guestSeatOf(tx, room),
          guestSeatId: await currentGuestId(tx, roomId) } : {}),
        ...(publicLink && access.rows[0]!.role === "host" && roomActive ? { link: publicLink } : {}) };
      const page: Array<{ seq: number; sender: string; text: string; createdAt: string;
        side?: "host" | "guest" }> = [];
      for (const row of messages) {
        const message = { seq: Number(row.seq), sender: row.name, text: row.text,
          createdAt: row.created_at.toISOString(), ...(!row.is_system ? { side: row.side } : {}) };
        const candidate = [...page, message];
        if (candidate.length > 100 || Buffer.byteLength(JSON.stringify({ ...base,
          messages: candidate, nextCursor: message.seq })) > CONNECT_SAVED_PAGE_BYTES) break;
        page.push(message);
      }
      if (messages.length && !page.length) throw new ConnectError("connect_message_limit", 409);
      const result = { ...base, messages: page,
        nextCursor: messages.length > page.length ? page.at(-1)!.seq : null };
      if (Buffer.byteLength(JSON.stringify(result)) > CONNECT_SAVED_PAGE_BYTES)
        throw new ConnectError("connect_message_limit", 409);
      return result;
    });
  }

  async deleteSaved(roomId: string, userId: string, workspaceId: string, address?: string) {
    return this.admittedParticipant(roomId, userId, workspaceId, "delete", () => this.roomTransaction(async tx => {
      await roomFor(tx, roomId, true);
      const access = await tx.query<{ id: string }>(`SELECT s.id FROM relay_connect_seats s
        JOIN relay_connect_rooms r ON r.id=s.room_id WHERE s.room_id=$1 AND s.user_id=$2 AND (
          (s.role='host' AND r.workspace_id=$3 AND EXISTS (SELECT 1 FROM organization_memberships m
            WHERE m.user_id=$2 AND m.role<>'guest' AND m.organization_id=r.organization_id))
          OR (s.role='guest' AND s.guest_workspace_id=$3 AND r.host_user_id IS DISTINCT FROM $2 AND
            EXISTS (SELECT 1 FROM workspaces w JOIN organization_memberships m
              ON m.organization_id=w.organization_id WHERE w.id=s.guest_workspace_id AND m.user_id=$2 AND m.role<>'guest')))`,
        [roomId, userId, workspaceId]);
      if (!access.rows.length) throw missing();
      await tx.query(`UPDATE relay_connect_seats SET saved_deleted_at=$2 WHERE id=ANY($1::uuid[])`,
        [access.rows.map(row => row.id), this.now()]);
      await deleteInvisibleSaved(tx, roomId, this.now());
      const retained = await tx.query(`SELECT 1 FROM relay_connect_seats s
        JOIN relay_connect_rooms r ON r.id=s.room_id WHERE s.room_id=$1 AND
        (s.saved_deleted_at IS NULL AND ((s.role='host' AND r.workspace_id IS NOT NULL AND s.user_id=r.host_user_id AND
          EXISTS (SELECT 1 FROM organization_memberships m
            WHERE m.user_id=s.user_id AND m.role<>'guest' AND m.organization_id=r.organization_id))
        OR (s.role='guest' AND s.user_id IS NOT NULL AND r.host_user_id IS DISTINCT FROM s.user_id AND
          EXISTS (SELECT 1 FROM workspaces w JOIN organization_memberships m
            ON m.organization_id=w.organization_id WHERE w.id=s.guest_workspace_id AND m.user_id=s.user_id AND m.role<>'guest'))
        OR (s.role='guest' AND s.claim_hash IS NOT NULL AND s.claim_expires_at>$2))) LIMIT 1`,
        [roomId, this.now()]);
      if (!retained.rows.length) {
        await tx.query(`DELETE FROM relay_connect_saved_messages WHERE room_id=$1`, [roomId]);
        await tx.query(`UPDATE relay_connect_rooms SET task='' WHERE id=$1 AND state<>'active'`, [roomId]);
      }
      return { connectId: roomId, deleted: true };
    }), address);
  }

  /**
   * Whether this MCP-bound seat has no wake address yet. A seat joined while
   * its chat's Desktop identity could not be verified stays poll-only until a
   * later verified call adopts one. Read-only and lock-free; adoption rechecks.
   */
  async seatNeedsWake(roomId: string, binding: string): Promise<boolean> {
    if (!this.wake) return false;
    const rows = await this.db.query(`SELECT 1 FROM relay_connect_seats s JOIN relay_connect_rooms r ON r.id=s.room_id
      WHERE s.room_id=$1 AND s.binding_hash=$2 AND s.left_at IS NULL AND s.wake_address IS NULL
        AND s.user_id IS NOT NULL AND r.state='active' AND r.expires_at>$3 LIMIT 1`,
    [roomId, hashSecret(binding), this.now()]);
    return rows.rows.length > 0;
  }

  /**
   * Gives a poll-only MCP seat the verified Desktop address of the chat that
   * holds it, so later deliveries wake that chat. Only a seat with no address
   * takes one; an existing address is never replaced here. Messages already
   * waiting are not re-announced: the caller is using the room right now.
   */
  async adoptWake(roomId: string, binding: string, address: string): Promise<boolean> {
    if (!this.wake) return false;
    return this.roomTransaction(async tx => {
      const room = await roomFor(tx, roomId, "share");
      if (room.state !== "active" || room.expires_at <= this.now()) return false;
      const updated = await tx.query(`UPDATE relay_connect_seats SET wake_address=$3,wake_pending=false,
          wake_started_at=NULL,wake_attempts=0,wake_retry_at=NULL,wake_delivered_at=NULL
        WHERE room_id=$1 AND binding_hash=$2 AND left_at IS NULL AND wake_address IS NULL AND user_id IS NOT NULL
        RETURNING id`, [roomId, hashSecret(binding), address]);
      return updated.rows.length > 0;
    });
  }

  /**
   * Hands a signed-in seat to the Agent Relay Desktop of the chat it wakes:
   * the seat whose wake address is `address` gets a fresh room bearer, which
   * replaces any bearer issued before. Desktop then holds the seat like one it
   * created or joined itself: it polls the room and injects each message into
   * that chat. The MCP binding still works, so the chat can also read or send
   * through the tools. The caller has verified that `address` is this person's
   * Desktop identity in `workspaceId`; the seat must be theirs in that same
   * workspace (the host's room workspace, or the guest's own).
   */
  async claimForDesktop(roomId: string, input: { userId: string; workspaceId: string; address: string }) {
    return this.roomTransaction(async tx => {
      const room = await roomFor(tx, roomId, true); active(room, this.now());
      const seats = await tx.query<Seat>(`SELECT s.* FROM relay_connect_seats s
        WHERE s.room_id=$1 AND s.user_id=$2 AND s.wake_address=$3 AND s.left_at IS NULL
          AND ((s.role='host' AND $4::uuid=$5::uuid) OR (s.role='guest' AND s.guest_workspace_id=$4))
          AND EXISTS (SELECT 1 FROM organization_memberships m JOIN workspaces w ON w.organization_id=m.organization_id
            WHERE w.id=$4 AND m.user_id=$2 AND m.role<>'guest')
        ORDER BY s.joined_at LIMIT 2 FOR UPDATE`,
      [roomId, input.userId, input.address, input.workspaceId, room.workspace_id]);
      if (!seats.rows.length) throw missing();
      if (seats.rows.length > 1) throw new ConnectError("connect_seat_required", 409);
      const seat = seats.rows[0]!;
      if (seat.role === "host" && room.host_user_id !== input.userId) throw missing();
      const token = opaqueToken("rc_seat_");
      await tx.query(`UPDATE relay_connect_seats SET token_hash=$2 WHERE id=$1`, [seat.id, hashSecret(token)]);
      return { connect_id: room.id, role: seat.role, agent_name: seat.name, seat_token: token,
        expires_at: room.expires_at.toISOString() };
    });
  }

  /** Retry a bounded set of unread, undelivered room-only notices. No network call holds a room lock. */
  async retryWakes(limit = 20): Promise<number> {
    if (!this.wake) return 0;
    const now = this.now();
    const candidates = await this.db.query<{ id: string; room_id: string }>(`SELECT s.id,s.room_id
      FROM relay_connect_seats s JOIN relay_connect_rooms r ON r.id=s.room_id
      WHERE r.state='active' AND r.expires_at>$1 AND s.left_at IS NULL AND s.user_id IS NOT NULL
        AND s.wake_address IS NOT NULL AND s.wake_attempts<3
        AND ((s.role='host' AND r.workspace_id IS NOT NULL) OR
          (s.role='guest' AND s.guest_workspace_id IS NOT NULL))
        AND EXISTS (SELECT 1 FROM relay_connect_deliveries d WHERE d.seat_id=s.id
          AND d.acknowledged_at IS NULL)
        AND ((NOT s.wake_pending AND s.wake_retry_at IS NOT NULL AND s.wake_retry_at<=$1)
          OR (s.wake_pending AND s.wake_delivered_at IS NULL AND s.wake_started_at<=$2))
      ORDER BY coalesce(s.wake_retry_at,s.wake_started_at,s.joined_at) LIMIT $3`,
    [now, new Date(now.getTime() - 120_000), Math.max(0, Math.min(limit, 20))]);
    const dispatches: Promise<void>[] = [];
    let scheduled = 0;
    for (const candidate of candidates.rows) {
      try {
        const notice = await this.roomTransaction(async tx => {
          const room = await roomFor(tx, candidate.room_id, true);
          active(room, this.now());
          const seat = (await tx.query<Seat>(`SELECT * FROM relay_connect_seats WHERE id=$1
            AND room_id=$2 FOR UPDATE`, [candidate.id, candidate.room_id])).rows[0];
          const current = this.now();
          if (!seat || seat.left_at || !seat.user_id || !seat.wake_address || seat.wake_attempts >= 3 ||
            (seat.wake_pending && (seat.wake_delivered_at ||
              (seat.wake_started_at && seat.wake_started_at > new Date(current.getTime() - 120_000)))) ||
            (!seat.wake_pending && (!seat.wake_retry_at || seat.wake_retry_at > current))) return null;
          const workspaceId = seat.role === "host" ? room.workspace_id : seat.guest_workspace_id;
          if (!workspaceId) return null;
          const unread = await tx.query(`SELECT 1 FROM relay_connect_deliveries WHERE seat_id=$1
            AND acknowledged_at IS NULL LIMIT 1`, [seat.id]);
          if (!unread.rows.length) return null;
          const attempts = seat.wake_attempts + 1;
          const retryAt = new Date(current.getTime() + (attempts === 2 ? 120_000 : 240_000));
          const marked = await tx.query<{ wake_generation: string }>(`UPDATE relay_connect_seats
            SET wake_pending=true,wake_generation=wake_generation+1,wake_started_at=$2,
              wake_attempts=$3,wake_retry_at=$4,wake_delivered_at=NULL WHERE id=$1
            RETURNING wake_generation::text`, [seat.id, current, attempts, retryAt]);
          return { roomId: room.id, seatId: seat.id, userId: seat.user_id,
            workspaceId, address: seat.wake_address, generation: Number(marked.rows[0]!.wake_generation) };
        });
        if (notice) {
          scheduled++;
          dispatches.push(this.attemptWake([notice]));
        }
      } catch (error) {
        if (error instanceof ConnectError && ["connect_busy", "connect_ended", "connect_expired"].includes(error.code)) continue;
        await Promise.allSettled(dispatches);
        throw error;
      }
    }
    await Promise.all(dispatches);
    return scheduled;
  }

  async expire(limit = 100): Promise<number> {
    let expired = 0;
    for (let i = 0; i < limit; i++) {
      const found = await this.db.transaction(async tx => {
        const rows = await tx.query<{ id: string; expires_at: Date }>(`SELECT id,expires_at FROM relay_connect_rooms WHERE state='active' AND expires_at<=$1
          ORDER BY expires_at LIMIT 1 FOR UPDATE SKIP LOCKED`, [this.now()]);
        const id = rows.rows[0]?.id;
        if (!id) return false;
        await tx.query(`UPDATE relay_connect_rooms SET state='expired',
          task=CASE WHEN save_enabled THEN task ELSE '' END WHERE id=$1`, [id]);
        await tx.query(`UPDATE relay_connect_seats SET claim_expires_at=GREATEST(claim_expires_at,
          GREATEST(joined_at,$2::timestamptz) + interval '1 hour' * $3)
          WHERE room_id=$1 AND claim_hash IS NOT NULL`,
        [id, rows.rows[0]!.expires_at, CONNECT_CLAIM_DAYS * 24]);
        await tx.query(`UPDATE relay_connect_seats SET binding_hash=NULL,token_hash=NULL,own_agent_code_hash=NULL,
          wake_address=NULL,wake_pending=false,wake_started_at=NULL,wake_retry_at=NULL,
          wake_delivered_at=NULL WHERE room_id=$1`, [id]);
        await tx.query(`DELETE FROM relay_connect_messages WHERE room_id=$1`, [id]);
        await clearUnclaimedTask(tx, id, this.now());
        return true;
      });
      if (!found) break;
      expired++;
    }
    return expired;
  }

  async prune(): Promise<void> {
    await this.db.transaction(async tx => {
      const rooms = await tx.query<{ id: string }>(`SELECT id FROM relay_connect_rooms WHERE state<>'active' AND
        cleaned_at IS NULL AND coalesce(ended_at,expires_at)<$1 ORDER BY expires_at LIMIT 100 FOR UPDATE SKIP LOCKED`,
        [new Date(this.now().getTime() - 7 * 86_400_000)]);
      if (rooms.rows.length) {
        const ids = rooms.rows.map(row => row.id);
        await tx.query(`DELETE FROM relay_connect_messages WHERE room_id=ANY($1::uuid[])`, [ids]);
        await tx.query(`UPDATE relay_connect_rooms SET cleaned_at=$2 WHERE id=ANY($1::uuid[])`, [ids, this.now()]);
      }
      await tx.query(`DELETE FROM relay_connect_public_limits WHERE ctid IN
        (SELECT ctid FROM relay_connect_public_limits WHERE window_start<$1 LIMIT 1000)`,
        [new Date(this.now().getTime() - 86_400_000)]);
    });
    const expiredClaims = await this.db.query<{ room_id: string }>(`SELECT DISTINCT room_id FROM relay_connect_seats
      WHERE claim_expires_at<=$1 AND claim_hash IS NOT NULL ORDER BY room_id LIMIT 100`, [this.now()]);
    for (const row of expiredClaims.rows) {
      try {
        await this.roomTransaction(async tx => {
          const room = await tx.query(`SELECT 1 FROM relay_connect_rooms WHERE id=$1 FOR UPDATE`, [row.room_id]);
          if (!room.rows.length) return;
          await tx.query(`UPDATE relay_connect_seats SET claim_hash=NULL WHERE room_id=$1
            AND claim_expires_at<=$2 AND claim_hash IS NOT NULL`, [row.room_id, this.now()]);
          await deleteInvisibleSaved(tx, row.room_id, this.now());
          await clearUnclaimedTask(tx, row.room_id, this.now());
        });
      } catch (error) {
        if (!(error instanceof ConnectError && error.code === "connect_busy")) throw error;
      }
    }
    try { await this.roomTransaction(async tx => {
      const orphans = await tx.query<{ id: string }>(`SELECT r.id FROM relay_connect_rooms r WHERE
        ((r.state<>'active' AND r.task<>'') OR EXISTS
          (SELECT 1 FROM relay_connect_saved_messages m WHERE m.room_id=r.id)) AND
        NOT EXISTS (SELECT 1 FROM relay_connect_seats s WHERE s.room_id=r.id AND s.saved_deleted_at IS NULL AND
          ((s.role='host' AND r.workspace_id IS NOT NULL AND s.user_id=r.host_user_id AND
            EXISTS (SELECT 1 FROM organization_memberships om
              WHERE om.user_id=s.user_id AND om.role<>'guest' AND om.organization_id=r.organization_id))
          OR (s.role='guest' AND s.user_id IS NOT NULL AND r.host_user_id IS DISTINCT FROM s.user_id AND
            EXISTS (SELECT 1 FROM workspaces w JOIN organization_memberships om
              ON om.organization_id=w.organization_id WHERE w.id=s.guest_workspace_id AND om.user_id=s.user_id AND om.role<>'guest'))
          OR (s.role='guest' AND s.claim_hash IS NOT NULL AND s.claim_expires_at>$1)))
        ORDER BY r.created_at LIMIT 100 FOR UPDATE OF r SKIP LOCKED`, [this.now()]);
      if (!orphans.rows.length) return;
      const ids = orphans.rows.map(row => row.id);
      await tx.query(`DELETE FROM relay_connect_saved_messages WHERE room_id=ANY($1::uuid[])`, [ids]);
      await tx.query(`UPDATE relay_connect_rooms SET task='' WHERE id=ANY($1::uuid[]) AND state<>'active'`, [ids]);
    }); } catch (error) {
      if (!(error instanceof ConnectError && error.code === "connect_busy")) throw error;
    }
  }
}
