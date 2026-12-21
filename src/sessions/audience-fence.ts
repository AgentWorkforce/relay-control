import type { Database } from "../database.js";
import type { AccessReply, AccessRequest, AccessTransport } from "./access.js";
import { isRecord } from "./history.js";
import {
  commitManual,
  defaultEverSent,
  markProven,
  proofMatches,
  supersede,
  taggedReason,
  whileCurrent,
  type Key,
  type Target,
} from "./audience-ledger.js";
import { applyPatch, cardOf, samePolicy, type Card } from "./audience-policy.js";

/**
 * "Manual choices win" (docs/proposals/session-created-v1-control.md): every access write Control
 * sends as a person (dashboard, MCP, audience, group share) goes through this transport when the
 * ledger is on. It commits the fence first, sends as the person, then proves it or leaves it to
 * recovery. A change that would leave the policy as it is goes as a `fence: true` write, so the
 * version always advances and a delayed default cannot land after it.
 */

const ACCESS = /^\/v1\/sessions\/([^/]+)\/access(\/reset)?$/;

export type FenceContext = { db: Database; orgId: string; workspaceId: string; userId: string };

const refused = (message: string): AccessReply => ({
  kind: "response",
  status: 403,
  body: { ok: false, error: { code: "session_audience_suppressed", message } },
});

export function fencedTransport(context: FenceContext, send: AccessTransport): AccessTransport {
  return async (request) => {
    const match = request.path.match(ACCESS);
    const write = match && ((request.method === "PATCH" && !match[2]) || (request.method === "POST" && match[2] === "/reset"));
    if (!write) return send(request);
    // Every write is fenced: a body Control cannot read, or one that is already a fence, is refused.
    if (!isRecord(request.body) || request.body.fence === true) return invalidBody();
    const sessionId = decodeURIComponent(match[1]!);
    const key: Key = { orgId: context.orgId, workspaceId: context.workspaceId, sessionId };
    const reset = Boolean(match[2]);

    const read = await send({ method: "GET", path: `/v1/sessions/${match[1]}/access` });
    const current = read.kind === "response" && read.status === 200 ? cardOf(read.body) : null;
    if (!current) return read.kind === "response" && read.status === 200 ? { kind: "lost" } : read;
    const fenceable = isRecord(read.kind === "response" ? read.body : null) &&
      Array.isArray((read as { body: { features?: unknown } }).body.features) &&
      ((read as { body: { features: unknown[] } }).body.features).includes("fence");
    if (!fenceable) {
      // A relaygate without fences cannot close the window; nothing is committed or sent.
      return { kind: "response", status: 503, body: { ok: false, error: { code: "fence_unsupported", message: "relaygate does not support access fences" } } };
    }
    const policy = reset ? null : applyPatch(current.policy, request.body);
    if (!reset && !policy) return invalidBody();
    const target: Target = policy ? { policy } : { reset: true };

    const committed = await commitManual(context.db, key, target, context.userId);
    if (committed.outcome === "suppressed") return refused("This session is being erased; its access cannot change");
    const obligation = committed.obligation;

    const outgoing = (card: Card): AccessRequest => {
      const reason = taggedReason(obligation.reason, request.body?.reason);
      const expectedVersion = typeof request.body?.expectedVersion === "number" ? request.body.expectedVersion : card.version;
      const relabel = request.body?.label !== undefined && request.body.label !== card.policy.label;
      if (policy && !relabel && samePolicy(policy, card.policy)) {
        return { method: "PATCH", path: `/v1/sessions/${match[1]}/access`, body: { fence: true, expectedVersion, workspaceId: context.workspaceId, reason } };
      }
      return { ...request, body: { ...request.body, reason } };
    };

    let reply = await send(outgoing(current));
    if (reply.kind === "response" && reply.status === 409) {
      // Re-read once. When a default Control sent landed first (0 -> 1), retry as the person at the
      // new version, but only while this revision is still the current intent (not superseded, not
      // suppressed). The version check covers anything that commits after this.
      const again = await send({ method: "GET", path: `/v1/sessions/${match[1]}/access` });
      const newer = again.kind === "response" && again.status === 200 ? cardOf(again.body) : null;
      const retry = newer && newer.version > current.version && current.version === 0 &&
        await whileCurrent(context.db, obligation.id, (tx) => defaultEverSent(tx, key));
      if (retry) {
        const next = outgoing(newer);
        reply = await send({ ...next, body: { ...next.body, expectedVersion: newer.version } });
      }
      // Otherwise the obligation stays open: recovery narrows toward it through the deny-only writer.
    }
    if (reply.kind === "response" && reply.status === 200) {
      const card = cardOf(reply.body);
      await whileCurrent(context.db, obligation.id, async (tx) => {
        if (card && card.version >= 1 && proofMatches(obligation, card)) await markProven(tx, obligation, card.version, "applied");
      });
      return reply;
    }
    if (reply.kind === "response" && reply.status !== 409 && reply.status < 500) {
      // Refused, so nothing was written, and the person's change is never enforced. But when a
      // default Control sent may still land at version 0, the obligation stays open to deny that
      // default only: its target becomes the policy read before the write.
      const status = reply.status;
      await whileCurrent(context.db, obligation.id, async (tx) => {
        await tx.query("UPDATE session_audience_obligations SET share_outcome = 'failed' WHERE id = $1", [obligation.id]);
        if (current.version === 0 && await defaultEverSent(tx, key)) {
          await tx.query(
            "UPDATE session_audience_obligations SET target_policy = $2::jsonb, proof_policy = NULL, last_error = $3 WHERE id = $1",
            [obligation.id, JSON.stringify({ policy: current.policy }), `refused_${status}`],
          );
          return;
        }
        await supersede(tx, obligation.id, `refused_${status}`);
      });
    }
    // Lost, 5xx, or a 409 we could not settle: the obligation stays open for recovery.
    return reply;
  };
}

function invalidBody(): AccessReply {
  return { kind: "response", status: 400, body: { ok: false, error: { code: "relaygate_bad_request", message: "Session access change not understood" } } };
}
