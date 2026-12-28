import { webcrypto } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import type { SqlExecutor } from "../database.js";
import { normalizeDesktopSourceId } from "../desktop-source-id.js";
import { nativeContextRefusalReason } from "./native-context-refusal.js";
import {
  ATTESTATION_ARGUMENT, ATTESTATION_TYPE, attestationKeyId, decodeBase64Url, type AttestationStore,
} from "./copilot-attestation.js";

/**
 * Claude Code per-call chat identity, ported from Cloud's
 * `packages/web/lib/mcp/claude-attestation.ts`.
 *
 * Claude Code has no client-injected native chat field, so Agent Relay
 * Desktop's PreToolUse hook signs one per call: an Ed25519 JWS over the hook's
 * `session_id` (the chat), `tool_use_id`, the MCP tool name and the Desktop
 * source, with the key that source registered at identity sync. Claude Code
 * itself sends the same tool-use id as `params._meta["claudecode/toolUseId"]`,
 * which the model cannot set, so a proof binds to exactly one real tool call.
 * The proof is stripped before dispatch, lives at most 60 seconds and its
 * tool-use id is spent once. An MCP session id is never proof of a chat.
 *
 * Keys and spent ids share the Copilot store (desktop_attestation_keys and
 * mcp_attestation_tool_uses, migration 0020). Copilot nonces are stored as
 * `copilot:<src>:<nonce>`; a Claude tool-use id cannot contain `:`, so the two
 * never collide.
 *
 * Claude Code's auto mode refuses any call whose input a hook rewrote, so
 * Desktop may instead hand the proof off ahead of the call (POST
 * .../messaging/desktop-identities/attestations, kept in
 * mcp_attestation_handoffs, migration 0097) and send the call unchanged; the
 * route takes it by the call's `claudecode/toolUseId`.
 *
 * An async Desktop (capability claude_attestation_async_handoff) returns from
 * the hook at once and deposits the proof in the background, so a call may
 * arrive before its proof. Such a Desktop declares itself per token family (a
 * sentinel row `async-handoff:<tokenFamilyId>`, proof "") and deposits a
 * marker (proof "") for every call it will not sign. On a miss for a tool that
 * acts as the chat, a call from a declared family waits up to
 * CLAUDE_ASYNC_HANDOFF_WAIT_MS for the proof or the marker. A marker is never
 * a proof: it ends the wait with no attestation.
 *
 * Cursor chats use the same proof and path with `kind: "cursor"` (Cloud's
 * contract, docs/hosted-mcp-native-session-identity.md there). Cursor's
 * `beforeMCPExecution` hook can only allow or deny, so Agent Relay Desktop
 * points Cursor at its own stdio helper (`agent-relay-probe cursor-mcp`), which
 * attaches the proof and forwards the call. Cursor sends no per-call metadata
 * to check `tuid` against, so the hook's tool_use_id is only single-use, spent
 * once per source (`cursor:["<src>","<tuid>"]`), and the proof signs the exact forwarded `args`,
 * which must equal the call's arguments.
 */

export const CLAUDE_ATTESTATION_CAPABILITY = "com.agentrelay/claude-session-attestation";
export const CURSOR_ATTESTATION_CAPABILITY = "com.agentrelay/cursor-session-attestation";
export const CLAUDE_TOOL_USE_META = "claudecode/toolUseId";
export const CLAUDE_ATTESTATION_MAX_LIFETIME_SECONDS = 60;
export const CLAUDE_ATTESTATION_MAX_FUTURE_SKEW_SECONDS = 30;
/** Spent tool-use ids outlive their proof so instance clock skew cannot reopen them. */
export const CLAUDE_ATTESTATION_SPENT_RETENTION_SECONDS = 120;
/** A Claude proof never signs arguments; larger ones are refused. */
export const CLAUDE_ATTESTATION_MAX_PROOF_BYTES = 4096;
/** A Cursor proof signs the forwarded arguments, so it may be as large as a Copilot proof. */
export const CURSOR_ATTESTATION_MAX_PROOF_BYTES = 96 * 1024;

export class ClaudeAttestationError extends Error {
  constructor(readonly reason: string) {
    super(reason);
    this.name = "ClaudeAttestationError";
  }
}

export type AttestedKind = "claude" | "cursor";
export type ClaudeSenderBinding = { agentId: string; linkAddress: string; credentialDigest: string; toolUseId: string };
export type ClaudeAttestation = { nativeSession: { kind: AttestedKind; id: string }; sourceId: string; claudeSender?: ClaudeSenderBinding };

const UUID_LOWER = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const KID = /^[A-Za-z0-9_-]{22}$/;
const TOOL_USE_ID = /^[A-Za-z0-9_-]{1,200}$/;
/** Whether a value has the shape of Claude Code's tool-use id (never contains `:`). */
export const isClaudeToolUseId = (value: unknown): value is string => typeof value === "string" && TOOL_USE_ID.test(value);
/** Cursor's per-call tool_use_id, issued to the proof by Desktop (it may contain `:`, so the spent key is a JSON tuple). */
const CURSOR_TICKET = /^[A-Za-z0-9_.:-]{1,256}$/;
const CLAUDE_CLAIMS = ["v", "kind", "sid", "src", "tuid", "tool", "iat", "exp"];
const TOOL_NAME = /^[A-Za-z0-9_.-]{1,128}$/;

const fail = (reason: string): never => { throw new ClaudeAttestationError(reason); };
const object = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

function decodeJson(segment: string): Record<string, unknown> {
  const bytes = decodeBase64Url(segment);
  if (!bytes) return fail("malformed segment");
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return fail("malformed segment");
  }
  if (!object(value)) return fail("malformed segment");
  return value;
}

function hasExactKeys(value: Record<string, unknown>, keys: string[]): boolean {
  return Object.keys(value).length === keys.length && keys.every(key => Object.prototype.hasOwnProperty.call(value, key));
}

type SignedProof = {
  kind: AttestedKind;
  sid: string;
  src: string;
  tuid: string;
  tool: string;
  args?: unknown;
  iat: number;
  exp: number;
  kid: string;
  account?: { workspaceId: string; userId: string };
  claudeSender?: ClaudeSenderBinding;
  signingInput: string;
  signature: string;
};

/** Format checks only: compact JWS, exact header, exact claims for its kind. */
function parseProof(proof: unknown, provider: string | undefined): SignedProof {
  if (typeof proof !== "string" || proof.length > CURSOR_ATTESTATION_MAX_PROOF_BYTES) {
    return fail("proof is not a compact JWS");
  }
  const parts = proof.split(".");
  if (parts.length !== 3) return fail("proof is not a compact JWS");
  const [headerSegment, payloadSegment, signatureSegment] = parts as [string, string, string];

  const header = decodeJson(headerSegment);
  if (!hasExactKeys(header, ["alg", "kid", "typ"]) || header.alg !== "EdDSA" ||
      header.typ !== ATTESTATION_TYPE || typeof header.kid !== "string" || !KID.test(header.kid)) {
    return fail("unexpected header");
  }
  const payload = decodeJson(payloadSegment);
  const kind = payload.kind;
  if (kind !== "claude" && kind !== "cursor") return fail("unexpected payload");
  // A credential bound to one provider only accepts that provider's proofs.
  if (provider !== undefined && provider !== kind) return fail("provider mismatch");
  // Claude's proof is small and never signs arguments; a Cursor proof always signs them.
  if (kind === "claude" && proof.length > CLAUDE_ATTESTATION_MAX_PROOF_BYTES) return fail("proof is not a compact JWS");
  // A Cursor proof always signs the forwarded arguments: its ticket binds to nothing Cursor sends.
  const signsArgs = kind === "cursor";
  const claims = signsArgs ? [...CLAUDE_CLAIMS.slice(0, 6), "args", ...CLAUDE_CLAIMS.slice(6)] : CLAUDE_CLAIMS;
  const bound = kind === "claude" && payload.v === 2;
  const fields = bound ? [...claims, "agent_id", "link_address", "workspace_id", "user_id", "credential_sha256"] : claims;
  if (!hasExactKeys(payload, fields) || (!bound && payload.v !== 1) ||
      typeof payload.sid !== "string" || !UUID_LOWER.test(payload.sid) ||
      typeof payload.src !== "string" || payload.src.length < 1 || payload.src.length > 200 ||
      typeof payload.tuid !== "string" || !(kind === "claude" ? TOOL_USE_ID : CURSOR_TICKET).test(payload.tuid) ||
      (signsArgs && !object(payload.args)) ||
      typeof payload.tool !== "string" || !TOOL_NAME.test(payload.tool) ||
      !Number.isSafeInteger(payload.iat) || !Number.isSafeInteger(payload.exp)) {
    return fail("unexpected payload");
  }
  let binding: Pick<SignedProof, "account" | "claudeSender"> = {};
  if (bound) {
    if (typeof payload.agent_id !== "string" || !payload.agent_id ||
        typeof payload.link_address !== "string" || !payload.link_address ||
        typeof payload.workspace_id !== "string" || typeof payload.user_id !== "string" ||
        typeof payload.credential_sha256 !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(payload.credential_sha256)) {
      return fail("unexpected sender binding");
    }
    binding = { account: { workspaceId: payload.workspace_id, userId: payload.user_id },
      claudeSender: { agentId: payload.agent_id, linkAddress: payload.link_address,
        credentialDigest: payload.credential_sha256, toolUseId: payload.tuid } };
  }
  return {
    ...binding, kind, sid: payload.sid, src: normalizeDesktopSourceId(payload.src), tuid: payload.tuid, tool: payload.tool,
    ...(signsArgs ? { args: payload.args } : {}),
    iat: payload.iat as number, exp: payload.exp as number, kid: header.kid,
    signingInput: `${headerSegment}.${payloadSegment}`, signature: signatureSegment,
  };
}

/** Lifetime, expiry and the Ed25519 signature under the owner's registered key for the proof's source. */
async function checkSignature(proof: SignedProof, input: { workspaceId: string; userId: string; nowMs?: number },
  store: AttestationStore): Promise<void> {
  if (proof.account && (proof.account.workspaceId !== input.workspaceId || proof.account.userId !== input.userId)) return fail("account mismatch");
  const now = Math.floor((input.nowMs ?? Date.now()) / 1000);
  if (proof.exp < proof.iat || proof.exp - proof.iat > CLAUDE_ATTESTATION_MAX_LIFETIME_SECONDS) return fail("lifetime out of range");
  if (now > proof.exp) return fail("expired");
  if (proof.iat > now + CLAUDE_ATTESTATION_MAX_FUTURE_SKEW_SECONDS) return fail("issued in the future");

  const signature = decodeBase64Url(proof.signature);
  if (!signature || signature.byteLength !== 64) return fail("malformed signature");

  const encodedKey = await store.publicKey({
    workspaceId: input.workspaceId, userId: input.userId, sourceId: proof.src, kid: proof.kid,
  });
  const rawKey = encodedKey === null ? null : decodeBase64Url(encodedKey);
  if (!rawKey || rawKey.byteLength !== 32 || attestationKeyId(rawKey) !== proof.kid) return fail("unknown key");

  const key = await webcrypto.subtle.importKey("raw", rawKey, { name: "Ed25519" }, false, ["verify"]);
  const signed = new TextEncoder().encode(proof.signingInput);
  if (!await webcrypto.subtle.verify({ name: "Ed25519" }, key, signature, signed)) return fail("bad signature");
}

/**
 * Verifies one Claude Code or Cursor call proof. Every failure throws; success
 * yields the signed native chat and the Desktop source whose key signed it.
 * The tool-use id (Cursor: ticket) is spent only after the signature verifies.
 *
 * `provider` is the Desktop provider bound to the credential, when there is
 * one: the proof's kind must then equal it. `args` are the call's arguments
 * with the proof already removed; a Cursor proof's `args` must match them
 * exactly (JSON structural equality).
 */
export async function verifyClaudeAttestation(input: {
  proof: unknown;
  workspaceId: string;
  userId: string;
  toolUseId: unknown;
  toolName: unknown;
  args?: unknown;
  provider?: string;
  nowMs?: number;
}, store: AttestationStore): Promise<ClaudeAttestation> {
  const proof = parseProof(input.proof, input.provider);
  const { kind, tuid, src } = proof;

  // Claude Code's own call metadata, not anything the model wrote. Cursor
  // sends none, so its ticket is only a single-use nonce.
  if (kind === "claude" && (typeof input.toolUseId !== "string" || tuid !== input.toolUseId)) return fail("tool use mismatch");
  if (typeof input.toolName !== "string" || proof.tool !== input.toolName) return fail("tool mismatch");
  if (kind === "cursor" && !isDeepStrictEqual(proof.args, input.args)) return fail("arguments mismatch");

  await checkSignature(proof, input, store);

  const spent = await store.spend({
    workspaceId: input.workspaceId, userId: input.userId, // Self-host source ids and Cursor tickets may both contain `:`, so the
    // Cursor key encodes the pair unambiguously (never `:`-free, unlike Claude's).
    toolUseId: kind === "claude" ? tuid : `cursor:${JSON.stringify([src, tuid])}`,
    expiresAt: new Date((proof.exp + CLAUDE_ATTESTATION_SPENT_RETENTION_SECONDS) * 1000),
  });
  if (!spent) return fail("replayed tool use");
  return { nativeSession: { kind, id: proof.sid }, sourceId: src, ...(proof.claudeSender ? { claudeSender: proof.claudeSender } : {}) };
}

/**
 * Checks a Claude Code proof handed off ahead of its call (POST
 * .../messaging/desktop-identities/attestations): the same format, lifetime,
 * key and signature checks as verifyClaudeAttestation, with no call binding
 * (there is no call yet) and no spend. Only `kind: "claude"` is accepted.
 * The call that later takes it runs verifyClaudeAttestation in full.
 */
export async function verifyClaudeHandoff(input: {
  proof: unknown;
  workspaceId: string;
  userId: string;
  nowMs?: number;
}, store: AttestationStore): Promise<{ toolUseId: string; expiresAt: Date }> {
  const proof = parseProof(input.proof, "claude");
  await checkSignature(proof, input, store);
  return { toolUseId: proof.tuid, expiresAt: new Date((proof.exp + CLAUDE_ATTESTATION_SPENT_RETENTION_SECONDS) * 1000) };
}

/** A declared async Desktop's sentinel lives this long; Desktop refreshes it on each identity sync (every 30 min). */
export const CLAUDE_ASYNC_HANDOFF_SENTINEL_TTL_SECONDS = 2 * 60 * 60;
/** A marker ("no proof is coming for this call") lives this long. */
export const CLAUDE_UNATTESTED_MARKER_TTL_SECONDS = 180;
/** How long, in all since the first miss, a call from a declared async Desktop waits for its proof or marker. */
export const CLAUDE_ASYNC_HANDOFF_WAIT_MS = 10_000;
/** Delays between takes while waiting; the last one repeats until the wait ends. */
export const CLAUDE_ASYNC_HANDOFF_BACKOFF_MS = [100, 150, 250, 400, 500] as const;
/**
 * The sentinel's tool_use_id. The `:` means it can never equal a Claude
 * tool-use id, so no call can take it and no proof can be stored under it.
 */
export const claudeAsyncHandoffSentinel = (tokenFamilyId: string) => `async-handoff:${tokenFamilyId}`;

/**
 * Hosted tools that never act as the chat. Desktop neither signs nor marks
 * them, so a call to one is never made to wait for a proof. This mirrors
 * relay-app `desktop-core/src/claude_attestation.rs` `IDENTITY_FREE_TOOLS`;
 * keep the two lists identical.
 */
export const CLAUDE_IDENTITY_FREE_TOOLS: ReadonlySet<string> = new Set([
  "list_relay_agents",
  "get_relay_agent_card",
  "open_shared_sessions",
  "open_artifact",
  "search_shared_sessions",
  "get_shared_session",
  "get_shared_session_context",
  "list_session_timings",
  "list_session_summaries",
  "get_session_summary",
  "list_team_activity",
  "show_ui",
  "show_ui_guide",
]);

/**
 * Claude Code proofs handed off ahead of their call, keyed by the owner and
 * Claude's tool-use id (table mcp_attestation_handoffs, migration 0097). The
 * same table holds async Desktops' sentinels and markers, both with proof "".
 */
export type ClaudeHandoffStore = {
  /**
   * Stores a proof; "exists" when this exact proof is already stored,
   * "conflict" when another one is, "spent" when its tool use was already
   * spent by a call (nothing is stored then). A marker stored for the tool use,
   * by any token family, is replaced (the caller has verified the proof).
   */
  put(input: { workspaceId: string; userId: string; toolUseId: string; proof: string; expiresAt: Date;
    /** The depositing session's token family; null is stored but never matches a call. */
    tokenFamilyId: string | null }):
    Promise<"stored" | "exists" | "conflict" | "spent">;
  /**
   * Reads and deletes, atomically, the unexpired proof stored for this tool
   * use by the same token family as the call; null when there is none.
   */
  take(input: { workspaceId: string; userId: string; toolUseId: string; tokenFamilyId: string }): Promise<string | null>;
  /**
   * Declares this token family an async Desktop: upserts its sentinel
   * (`async-handoff:<tokenFamilyId>`, proof "") to expire
   * CLAUDE_ASYNC_HANDOFF_SENTINEL_TTL_SECONDS from now.
   */
  declareAsync(input: { workspaceId: string; userId: string; tokenFamilyId: string }): Promise<void>;
  /**
   * Stores a marker (proof "") for a call no proof is coming for, to expire
   * CLAUDE_UNATTESTED_MARKER_TTL_SECONDS from now. Never replaces a stored row
   * ("exists"), and stores nothing for a tool use a call already spent. A
   * verified proof deposited later replaces it.
   */
  markUnattested(input: { workspaceId: string; userId: string; toolUseId: string; tokenFamilyId: string }):
    Promise<"stored" | "exists" | "spent">;
  /** Whether this token family has an unexpired sentinel. Reads it; never deletes it. */
  asyncDeclared(input: { workspaceId: string; userId: string; tokenFamilyId: string }): Promise<boolean>;
};

/** The handoff store on the primary database: a row the handoff wrote is visible to the call that follows it. */
export function postgresClaudeHandoffStore(database: SqlExecutor): ClaudeHandoffStore {
  return {
    async put(input) {
      // Opportunistic sweep, as the spent-tool-use store does.
      await database.query(
        `DELETE FROM mcp_attestation_handoffs
          WHERE expires_at <= now() AND workspace_id = $1 AND user_id = $2`,
        [input.workspaceId, input.userId],
      );
      // A proof for a tool use a call already spent can never verify again.
      const spent = await database.query(
        `SELECT 1 FROM mcp_attestation_tool_uses
          WHERE workspace_id = $1 AND user_id = $2 AND tool_use_id = $3 AND expires_at > now()`,
        [input.workspaceId, input.userId, input.toolUseId],
      );
      if (spent.rows.length > 0) return "spent";
      // A row taken between the insert and the read is inserted again.
      for (let attempt = 0; attempt < 2; attempt++) {
        const inserted = await database.query<{ tool_use_id: string }>(
          `INSERT INTO mcp_attestation_handoffs (workspace_id, user_id, tool_use_id, proof, expires_at, token_family_id)
           VALUES ($1, $2, $3, $4, $5, $6)
           ON CONFLICT (workspace_id, user_id, tool_use_id) DO NOTHING
           RETURNING tool_use_id`,
          [input.workspaceId, input.userId, input.toolUseId, input.proof, input.expiresAt, input.tokenFamilyId],
        );
        if (inserted.rows.length === 1) return "stored";
        // A marker (proof "") is unsigned, so it never keeps out a proof that
        // verified, whichever token family left it: one statement replaces it
        // only while it is still a marker. A real proof is never replaced.
        const replaced = await database.query<{ tool_use_id: string }>(
          `UPDATE mcp_attestation_handoffs SET proof = $4, expires_at = $5, token_family_id = $6
            WHERE workspace_id = $1 AND user_id = $2 AND tool_use_id = $3 AND proof = ''
            RETURNING tool_use_id`,
          [input.workspaceId, input.userId, input.toolUseId, input.proof, input.expiresAt, input.tokenFamilyId],
        );
        if (replaced.rows.length === 1) return "stored";
        const existing = await database.query<{ proof: string; token_family_id: string | null }>(
          `SELECT proof, token_family_id FROM mcp_attestation_handoffs
            WHERE workspace_id = $1 AND user_id = $2 AND tool_use_id = $3`,
          [input.workspaceId, input.userId, input.toolUseId],
        );
        const stored = existing.rows[0];
        // The same proof from another session family is not a retry of this deposit.
        if (stored !== undefined) {
          return stored.proof === input.proof && stored.token_family_id === input.tokenFamilyId ? "exists" : "conflict";
        }
      }
      return "conflict";
    },
    async take(input) {
      const result = await database.query<{ proof: string }>(
        `DELETE FROM mcp_attestation_handoffs
          WHERE workspace_id = $1 AND user_id = $2 AND tool_use_id = $3 AND token_family_id = $4
            AND expires_at > now()
          RETURNING proof`,
        [input.workspaceId, input.userId, input.toolUseId, input.tokenFamilyId],
      );
      return result.rows[0]?.proof ?? null;
    },
    async declareAsync(input) {
      await database.query(
        `INSERT INTO mcp_attestation_handoffs (workspace_id, user_id, tool_use_id, proof, expires_at, token_family_id)
         VALUES ($1, $2, $3, '', now() + make_interval(secs => $4), $5)
         ON CONFLICT (workspace_id, user_id, tool_use_id)
           DO UPDATE SET expires_at = EXCLUDED.expires_at, token_family_id = EXCLUDED.token_family_id`,
        [input.workspaceId, input.userId, claudeAsyncHandoffSentinel(input.tokenFamilyId),
          CLAUDE_ASYNC_HANDOFF_SENTINEL_TTL_SECONDS, input.tokenFamilyId],
      );
    },
    async markUnattested(input) {
      // The same sweep as put: an expired row must not keep a fresh marker out.
      await database.query(
        `DELETE FROM mcp_attestation_handoffs
          WHERE expires_at <= now() AND workspace_id = $1 AND user_id = $2`,
        [input.workspaceId, input.userId],
      );
      const spent = await database.query(
        `SELECT 1 FROM mcp_attestation_tool_uses
          WHERE workspace_id = $1 AND user_id = $2 AND tool_use_id = $3 AND expires_at > now()`,
        [input.workspaceId, input.userId, input.toolUseId],
      );
      if (spent.rows.length > 0) return "spent";
      // A stored row (a real proof, or this marker again) is never replaced.
      const inserted = await database.query(
        `INSERT INTO mcp_attestation_handoffs (workspace_id, user_id, tool_use_id, proof, expires_at, token_family_id)
         VALUES ($1, $2, $3, '', now() + make_interval(secs => $4), $5)
         ON CONFLICT (workspace_id, user_id, tool_use_id) DO NOTHING
         RETURNING tool_use_id`,
        [input.workspaceId, input.userId, input.toolUseId, CLAUDE_UNATTESTED_MARKER_TTL_SECONDS, input.tokenFamilyId],
      );
      return inserted.rows.length === 1 ? "stored" : "exists";
    },
    async asyncDeclared(input) {
      const result = await database.query(
        `SELECT 1 FROM mcp_attestation_handoffs
          WHERE workspace_id = $1 AND user_id = $2 AND tool_use_id = $3 AND token_family_id = $4
            AND expires_at > now()`,
        [input.workspaceId, input.userId, claudeAsyncHandoffSentinel(input.tokenFamilyId), input.tokenFamilyId],
      );
      return result.rows.length > 0;
    },
  };
}

type ToolCallRequest = { method?: unknown; params?: { name?: unknown; arguments?: unknown; _meta?: Record<string, unknown> } };

function takeProof(message: unknown): { present: boolean; proof?: unknown } {
  const request = message as ToolCallRequest | null;
  if (!object(request) || request.method !== "tools/call") return { present: false };
  const args = request.params?.arguments;
  if (!object(args) || !Object.prototype.hasOwnProperty.call(args, ATTESTATION_ARGUMENT)) return { present: false };
  const proof = args[ATTESTATION_ARGUMENT];
  delete args[ATTESTATION_ARGUMENT];
  return { present: true, proof };
}

/**
 * Operator log for the handoff take: outcome and a fixed reason code only,
 * never the proof, the tool-use id or key material.
 */
export type ClaudeHandoffLog = (message: string, fields: Record<string, unknown>) => void;
export const CLAUDE_HANDOFF_TAKE_LOG = "claude attestation handoff take";
const defaultHandoffLog: ClaudeHandoffLog = (message, fields) => console.warn(`[selfhost-mcp] ${message}`, fields);

/**
 * The take's optional async-handoff clock; tests inject it so nothing really
 * waits. `timer` bounds each store read in the wait by the time left: its
 * promise settles when `ms` have passed, and `cancel` stops it early.
 */
export type ClaudeHandoffClock = {
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
  timer?: (ms: number) => { elapsed: Promise<void>; cancel: () => void };
};
const defaultSleep = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms));
const defaultTimer = (ms: number) => {
  let handle: ReturnType<typeof setTimeout> | undefined;
  const elapsed = new Promise<void>(resolve => { handle = setTimeout(resolve, ms); });
  return { elapsed, cancel: () => clearTimeout(handle) };
};
const TIMED_OUT: unique symbol = Symbol("timed out");

/**
 * The handoff options. `onWait` runs once when the call starts waiting for a
 * late proof (a declared family's miss, or a read the wait budget cut off), so
 * the caller can re-check its credential before acting on the result: the
 * credential may have been revoked meanwhile.
 */
export type ClaudeHandoffOptions = {
  store: ClaudeHandoffStore;
  log?: ClaudeHandoffLog;
  onWait?: () => void;
} & ClaudeHandoffClock;

/**
 * Removes the proof from the parsed request in place, so no tool ever sees or
 * echoes it, then verifies it when this is a desktop-managed Claude Code or
 * Cursor call.
 * Returns no attestation when the request carries no proof, or carries one on
 * a call outside desktop management (stripped and ignored). Throws when a
 * proof fails, is batched, or arrives on a credential bound to another
 * provider.
 *
 * With no proof in the arguments, a single desktop-managed `tools/call` on an
 * unbound or Claude credential (never Cursor or Copilot) that carries Claude
 * Code's `_meta["claudecode/toolUseId"]` takes the proof Desktop handed off
 * for that tool use by the same session token family, if any, and verifies it exactly as an in-argument proof
 * (tool, tool use, lifetime, spend). Nothing handed off is no attestation,
 * and neither is a store failure while taking it (logged; the call fails
 * closed). A store failure while verifying a proof still throws.
 *
 * A marker (proof "") is no attestation and is never verified. On a miss, a
 * call to a tool that acts as the chat (not CLAUDE_IDENTITY_FREE_TOOLS) from a
 * token family that declared async handoff keeps taking, with
 * CLAUDE_ASYNC_HANDOFF_BACKOFF_MS between takes, for up to
 * CLAUDE_ASYNC_HANDOFF_WAIT_MS since the first miss, store reads included
 * (a read still pending at the deadline is abandoned); still nothing is no
 * attestation (`miss_after_wait`). An actor call without a declaration
 * takes once more without sleeping to catch a deposit during the declaration
 * read. `onWait` requests credential revalidation after waiting or recovering
 * a handoff on the recheck.
 */
export async function claudeAttestationFor(body: unknown, headers: Headers, auth: {
  workspaceId: string;
  userId: string;
  desktopMcpProvider?: string;
  /** The calling session's token family; a handoff is taken only by the family that deposited it. */
  tokenFamilyId?: string;
}, store: AttestationStore, nowMs?: number,
handoff?: ClaudeHandoffOptions): Promise<ClaudeAttestation | undefined> {
  if (Array.isArray(body)) {
    const present = body.map(takeProof).some(result => result.present);
    if (present) return fail("batched proof");
    return undefined;
  }
  const taken = takeProof(body);
  const managed = auth.desktopMcpProvider !== undefined || headers.get("x-agent-relay-desktop") === "1";
  if (!managed) return undefined;
  const provider = auth.desktopMcpProvider;
  if (!taken.present) {
    if (!handoff || (provider !== undefined && provider !== "claude")) return undefined;
    const request = body as ToolCallRequest | null;
    if (!object(request) || request.method !== "tools/call") return undefined;
    const params = request.params;
    const toolUseId = object(params) && object(params._meta) ? params._meta[CLAUDE_TOOL_USE_META] : undefined;
    if (!isClaudeToolUseId(toolUseId)) return undefined;
    const log = handoff.log ?? defaultHandoffLog;
    const toolName = typeof params?.name === "string" ? params.name : null;
    const owner = { workspace_id: auth.workspaceId, user_id: auth.userId, tool: toolName };
    // The tool-use id is not a secret: only the session family that deposited
    // the proof may take it, and a call with no family takes nothing.
    const tokenFamilyId = auth.tokenFamilyId;
    if (!tokenFamilyId) {
      log(CLAUDE_HANDOFF_TAKE_LOG, { ...owner, outcome: "unbound" });
      return undefined;
    }
    const key = { workspaceId: auth.workspaceId, userId: auth.userId, tokenFamilyId };
    const take = () => handoff.store.take({ ...key, toolUseId });
    let proof: string | null;
    let waited = false;
    const startWaiting = () => {
      if (waited) return;
      waited = true;
      handoff.onWait?.();
    };
    try {
      proof = await take();
      // Wait only for a tool Desktop signs or marks, and only for a family
      // that declared it deposits in the background (old Desktops never do).
      if (proof === null && toolName !== null && !CLAUDE_IDENTITY_FREE_TOOLS.has(toolName)) {
        const sleep = handoff.sleep ?? defaultSleep;
        const now = handoff.now ?? Date.now;
        const timer = handoff.timer ?? defaultTimer;
        // The whole wait, store reads included, fits in the budget since the first miss.
        const deadline = now() + CLAUDE_ASYNC_HANDOFF_WAIT_MS;
        const bounded = async <T>(read: Promise<T>): Promise<T | typeof TIMED_OUT> => {
          // A read abandoned at the deadline may still fail later; that is not this call's error.
          read.catch(() => undefined);
          const remaining = deadline - now();
          if (remaining <= 0) return TIMED_OUT;
          const limit = timer(remaining);
          try {
            return await Promise.race([read, limit.elapsed.then((): typeof TIMED_OUT => TIMED_OUT)]);
          } finally {
            limit.cancel();
          }
        };
        const declared = await bounded(handoff.store.asyncDeclared(key));
        if (declared === TIMED_OUT) startWaiting();
        else if (declared) {
          startWaiting();
          for (let attempt = 0; proof === null; attempt++) {
            const remaining = deadline - now();
            if (remaining <= 0) break;
            const delay = CLAUDE_ASYNC_HANDOFF_BACKOFF_MS[Math.min(attempt, CLAUDE_ASYNC_HANDOFF_BACKOFF_MS.length - 1)]!;
            await sleep(Math.min(delay, remaining));
            const taken = await bounded(take());
            if (taken === TIMED_OUT) break;
            proof = taken;
          }
        } else if (now() < deadline) {
          // A deposit can commit during the declaration read. Await the atomic
          // take so the call sees any proof that the recheck consumes.
          proof = await take();
          if (proof !== null) startWaiting();
        }
      }
    } catch (error) {
      // A store failure here never fails the call: it proceeds with no
      // attestation, so actor tools fail closed with today's guidance.
      log(CLAUDE_HANDOFF_TAKE_LOG, { ...owner, outcome: "error", error: error instanceof Error ? error.name : "unknown" });
      return undefined;
    }
    if (proof === null) {
      log(CLAUDE_HANDOFF_TAKE_LOG, { ...owner, outcome: waited ? "miss_after_wait" : "miss" });
      return undefined;
    }
    // A marker: Desktop said no proof is coming for this call. Never verified.
    if (proof === "") {
      log(CLAUDE_HANDOFF_TAKE_LOG, { ...owner, outcome: "unattested" });
      return undefined;
    }
    try {
      const attested = await verifyClaudeAttestation({
        proof, workspaceId: auth.workspaceId, userId: auth.userId,
        toolUseId, toolName: params?.name, args: params?.arguments, provider: "claude", nowMs,
      }, store);
      log(CLAUDE_HANDOFF_TAKE_LOG, { ...owner, outcome: "hit" });
      return attested;
    } catch (error) {
      if (error instanceof ClaudeAttestationError) {
        log(CLAUDE_HANDOFF_TAKE_LOG, { ...owner, outcome: "verify_failed", reason: nativeContextRefusalReason("claude_attestation", error) });
      }
      throw error;
    }
  }
  if (provider !== undefined && provider !== "claude" && provider !== "cursor") return fail("provider mismatch");
  const params = (body as ToolCallRequest).params;
  return verifyClaudeAttestation({
    proof: taken.proof, workspaceId: auth.workspaceId, userId: auth.userId,
    toolUseId: params?._meta?.[CLAUDE_TOOL_USE_META], toolName: params?.name, args: params?.arguments, provider, nowMs,
  }, store);
}
