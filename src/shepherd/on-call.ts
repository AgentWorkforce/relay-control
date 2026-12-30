// Source only. No runtime wiring, default recipient, Slack client or workflow continuation.
import { createHash, randomUUID } from "node:crypto";
import { z } from "zod";

const member = z.string().regex(/^[UW][A-Z0-9]{6,}$/);
const timestamp = z.string().regex(/^[1-9][0-9]{9}\.[0-9]{6}$/);
const subscriptionPin = z.string().regex(/^[a-zA-Z0-9._:-]{1,128}$/);
const route = z
  .strictObject({
    environment: z.literal("staging"),
    workspaceId: z.uuid(),
    identityId: z.uuid(),
    repo: z.enum(["relay-app", "relay-control"]),
    teamId: z.string().regex(/^T[A-Z0-9]{6,}$/),
    channel: z.string().regex(/^C[A-Z0-9]{8,}$/),
    connectionId: z.uuid(),
    authorizationRevision: z.string().regex(/^(0|[1-9][0-9]*)$/),
    // Independent of the connection. Re-enrollment cannot inherit an incident.
    subscriptionId: subscriptionPin,
    subscriptionRevision: subscriptionPin,
    appId: z.string().regex(/^A[A-Z0-9]{6,}$/),
    botUserId: member,
    responders: z.array(member).min(1).max(10),
  })
  .refine((r) => new Set(r.responders).size === r.responders.length && !r.responders.includes(r.botUserId));

// Internal projection of an independently verified expired watch. Never accept message bodies.
const watch = z.strictObject({
  workspaceId: z.uuid(),
  identityId: z.uuid(),
  repo: z.enum(["relay-app", "relay-control"]),
  receipt: z.string().regex(/^[a-f0-9]{64}$/),
});
const reply = z.strictObject({
  route,
  member: z.literal(true),
  human: z.literal(true),
  eventId: z.string().regex(/^Ev[A-Z0-9]{6,}$/),
  kind: z.literal("message"),
  signed: z.literal(true),
  edited: z.literal(false),
  bot: z.literal(false),
  sender: member,
  threadTs: timestamp,
  ts: timestamp,
  command: z.string().max(40),
});
export type OnCallRoute = z.infer<typeof route>;
export type ReplyWatch = z.infer<typeof watch>;
type Reply = z.infer<typeof reply>;
type Reservation = { key: string; messageId: string; route: OnCallRoute };
type Posted = Reservation & { ts: string };

export interface IncidentStore {
  // Atomic insert-if-absent. Never reissue a reservation after a crash or route change.
  reserve(candidate: Reservation): Promise<boolean>;
  find(key: string): Promise<Reservation | Posted | null>;
  // Compare and set the exact reservation. Never replace a different timestamp.
  confirm(post: Posted): Promise<boolean>;
  // Atomically check the original subscription ID and revision and connection
  // authorization revision at commit, including on duplicate acknowledgments.
  // Unique event per team and first acknowledgement per incident in one transaction.
  // A duplicate requires a positive match. A revoked binding or mismatched event is refused.
  acknowledge(post: Posted, evidence: Pick<Reply, "eventId" | "sender" | "ts">):
    Promise<"acknowledged" | "duplicate" | "refused">;
}

// Trusted host ports. The provider must recheck the exact binding, bot and public
// channel membership at use. No redirects, automatic retries or ambient user credential.
export interface IncidentProvider {
  currentRoute(): Promise<OnCallRoute | null>;
  // Re-read canonical watch eligibility, authorization and active subscription.
  eligible(route: OnCallRoute, watch: ReplyWatch): Promise<boolean>;
  post(route: OnCallRoute, messageId: string, text: string): Promise<unknown>;
  lookup(route: OnCallRoute, messageId: string): Promise<unknown>;
  // Relayfile owns signature verification and event normalization. Resolve an opaque
  // reference, never a request-supplied "signed" flag. Recheck live human membership.
  verifiedReply(route: OnCallRoute, eventRef: string): Promise<unknown>;
}

const hash = (parts: unknown[]) => createHash("sha256").update(JSON.stringify(parts)).digest("hex");
function incidentKey(w: ReplyWatch) {
  return hash(["reply-gap-v1", w.workspaceId, w.identityId, w.repo, w.receipt]);
}
function same(a: OnCallRoute, b: OnCallRoute) {
  // Parsed strict objects have schema key order. Treat responder changes as rotation.
  return JSON.stringify(route.parse(a)) === JSON.stringify(route.parse(b));
}

export function incidentAdapter(
  config: OnCallRoute | null,
  store: IncidentStore,
  provider: IncidentProvider,
) {
  const pinned = config && route.parse(config);
  if (pinned) {
    Object.freeze(pinned.responders);
    Object.freeze(pinned);
  }
  async function current() {
    if (!pinned) return false;
    const live = await provider.currentRoute();
    return !!live && same(pinned, live);
  }
  async function existing(key: string): Promise<Posted | Reservation | null> {
    const row = await store.find(key);
    if (
      !row ||
      row.key !== key ||
      !pinned ||
      !same(pinned, row.route) ||
      !z.uuid().safeParse(row.messageId).success
    )
      return null;
    return row;
  }

  async function deliver(input: ReplyWatch) {
    if (!pinned) return "disabled";
    const w = watch.parse(input);
    if (
      w.workspaceId !== pinned.workspaceId ||
      w.identityId !== pinned.identityId ||
      w.repo !== pinned.repo ||
      !(await current())
    )
      return "refused";
    Object.freeze(w);
    if ((await provider.eligible(pinned, w)) !== true) return "refused";
    const key = incidentKey(w);
    const candidate = Object.freeze({ key, route: pinned, messageId: randomUUID() });
    const fresh = await store.reserve(candidate);
    if (typeof fresh !== "boolean") return "refused";
    const row = await existing(key);
    if (!row || (fresh && row.messageId !== candidate.messageId)) return "refused";
    if ("ts" in row) return timestamp.safeParse(row.ts).success ? "recorded" : "refused";
    if (!(await current()) || (fresh && (await provider.eligible(pinned, w)) !== true)) return "refused";
    try {
      const result = fresh
        ? await provider.post(
            pinned,
            row.messageId,
            "Staging " +
              w.repo +
              " missed an automatic reply. Acknowledge only in this thread with ACK " +
              row.messageId,
          )
        : await provider.lookup(pinned, row.messageId);
      const proof = z.strictObject({ route, messageId: z.uuid(), ts: timestamp }).safeParse(result);
      if (!proof.success || proof.data.messageId !== row.messageId || !same(pinned, proof.data.route))
        return "uncertain";
      return (await store.confirm({ ...row, ts: proof.data.ts })) ? "recorded" : "uncertain";
    } catch {
      // Even a timeout before a post receipt may have taken effect.
      return "uncertain";
    }
  }

  async function acknowledge(input: ReplyWatch, eventRef: string) {
    if (!pinned) return "disabled";
    const w = watch.parse(input);
    if (
      w.workspaceId !== pinned.workspaceId ||
      w.identityId !== pinned.identityId ||
      w.repo !== pinned.repo ||
      !(await current())
    )
      return "refused";
    const row = await existing(incidentKey(w));
    if (!row || !("ts" in row) || !timestamp.safeParse(row.ts).success) return "unconfirmed";
    const parsed = reply.safeParse(await provider.verifiedReply(pinned, eventRef));
    if (!parsed.success) return "refused";
    const r = parsed.data;
    if (
      !same(pinned, r.route) ||
      !pinned.responders.includes(r.sender) ||
      r.threadTs !== row.ts ||
      r.ts <= row.ts ||
      r.command !== "ACK " + row.messageId ||
      !(await current())
    )
      return "refused";
    const { eventId, sender, ts } = r;
    const outcome = await store.acknowledge(row, { eventId, sender, ts });
    return outcome === "acknowledged" || outcome === "duplicate" ? outcome : "refused";
  }
  return { deliver, acknowledge };
}
