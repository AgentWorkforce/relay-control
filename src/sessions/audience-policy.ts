import { isRecord } from "./history.js";

/**
 * A session's effective access as relaygate reports it, for the default-audience ledger
 * (docs/proposals/session-created-v1-control.md). Only what proof compares: mode, the combined
 * ACL, per-person grants, the owning gid and the label.
 */

export type Perm = "r" | "w" | "rw";
export type Policy = {
  mode: string;
  acl: Array<{ gid: number; perm: Perm }>;
  users: Array<{ userId: string; perm: Perm }>;
  gid: number | null;
  label: string | null;
};
export type Card = { policy: Policy; version: number; runtime: boolean; reset: boolean; private: boolean };

const MODE = /^[0246]{3}$/;
const PERMS = new Set(["r", "w", "rw"]);

/** relaygate's access card (`GET .../access`, a write's 200, or a service writer's GET). Null when it is not one. */
export function cardOf(body: unknown): Card | null {
  if (!isRecord(body) || !isRecord(body.access)) return null;
  const access = body.access;
  if (typeof access.mode !== "string" || !MODE.test(access.mode)) return null;
  if (!Number.isSafeInteger(access.version) || (access.version as number) < 0) return null;
  const acl = Array.isArray(access.acl) ? access.acl : [];
  const users = Array.isArray(access.users) ? access.users : [];
  if (acl.some((e) => !isRecord(e) || !Number.isSafeInteger(e.gid) || !PERMS.has(e.perm as string))) return null;
  if (users.some((e) => !isRecord(e) || typeof e.userId !== "string" || !PERMS.has(e.perm as string))) return null;
  return {
    policy: normalize({
      mode: access.mode,
      acl: acl as Policy["acl"],
      users: users as Policy["users"],
      gid: Number.isSafeInteger(access.gid) ? (access.gid as number) : null,
      label: typeof access.label === "string" ? access.label : null,
    }),
    version: access.version as number,
    runtime: body.runtime === true,
    reset: body.reset === true || access.reset === true,
    private: body.private === true,
  };
}

export function normalize(policy: Policy): Policy {
  return {
    mode: policy.mode,
    acl: [...policy.acl].map((e) => ({ gid: e.gid, perm: e.perm })).sort((a, b) => a.gid - b.gid),
    users: [...policy.users].map((e) => ({ userId: e.userId, perm: e.perm })).sort((a, b) => (a.userId < b.userId ? -1 : a.userId > b.userId ? 1 : 0)),
    gid: policy.gid,
    label: policy.label,
  };
}

/**
 * Equal for proof: mode, ACL, per-person grants and the owning gid. The label grants nothing, and a
 * PATCH that leaves it out may clear it, so it is not compared.
 */
export function samePolicy(a: Policy, b: Policy): boolean {
  const key = (p: Policy) => JSON.stringify({ ...normalize(p), label: null });
  return key(a) === key(b);
}

/** Group and other cleared, no ACL entry and no per-person grant. */
export function isPrivate(policy: Pick<Policy, "mode" | "acl" | "users">): boolean {
  return policy.mode[1] === "0" && policy.mode[2] === "0" && policy.acl.length === 0 && policy.users.length === 0;
}

const permBits = (perm: Perm) => (perm === "rw" ? 3 : perm === "r" ? 1 : 2);
const permOf = (bits: number): Perm | null => (bits === 3 ? "rw" : bits === 1 ? "r" : bits === 2 ? "w" : null);

/** True when `next` only takes away from `current`: same owner digit, bits cleared, grants removed or reduced. */
export function isSubset(next: Policy, current: Policy): boolean {
  if (next.mode[0] !== current.mode[0]) return false;
  for (const digit of [1, 2]) if ((Number(next.mode[digit]) & ~Number(current.mode[digit])) !== 0) return false;
  const within = <K>(entries: Array<{ perm: Perm } & K>, held: Array<{ perm: Perm } & K>, id: (e: K) => string) =>
    entries.every((e) => {
      const h = held.find((x) => id(x) === id(e));
      return h !== undefined && (permBits(e.perm) & ~permBits(h.perm)) === 0;
    });
  return within(next.acl, current.acl, (e: { gid: number }) => String(e.gid)) &&
    within(next.users, current.users, (e: { userId: string }) => e.userId);
}

/**
 * What recovery may write toward a target it cannot apply: the target intersected with the current
 * policy. The owner digit, gid and label stay the current ones; never a bit or grant the current lacks.
 */
export function intersect(target: Policy, current: Policy): Policy {
  const mode = current.mode[0] + [1, 2].map((d) => String(Number(target.mode[d]) & Number(current.mode[d]))).join("");
  const acl = current.acl.flatMap((h) => {
    const t = target.acl.find((e) => e.gid === h.gid);
    const perm = t ? permOf(permBits(t.perm) & permBits(h.perm)) : null;
    return perm ? [{ gid: h.gid, perm }] : [];
  });
  const users = current.users.flatMap((h) => {
    const t = target.users.find((e) => e.userId === h.userId);
    const perm = t ? permOf(permBits(t.perm) & permBits(h.perm)) : null;
    return perm ? [{ userId: h.userId, perm }] : [];
  });
  return normalize({ mode, acl, users, gid: current.gid, label: current.label });
}

/** The private policy for a session whose current policy is `current`: owner digit kept. */
export function privateOf(current: Policy): Policy {
  return normalize({ mode: `${current.mode[0]}00`, acl: [], users: [], gid: current.gid, label: current.label });
}

/** A person's PATCH body applied over the current policy: the fields it names replace those. */
export function applyPatch(current: Policy, body: Record<string, unknown>): Policy | null {
  const mode = body.mode === undefined ? current.mode : body.mode;
  if (typeof mode !== "string" || !MODE.test(mode)) return null;
  const acl = body.acl === undefined ? current.acl : body.acl;
  const users = body.users === undefined ? current.users : body.users;
  if (!Array.isArray(acl) || !Array.isArray(users)) return null;
  const label = body.label === undefined ? current.label : body.label;
  if (label !== null && typeof label !== "string") return null;
  return normalize({ mode, acl: acl as Policy["acl"], users: users as Policy["users"], gid: current.gid, label });
}
