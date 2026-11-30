// Unmounted. Call in the grant transaction after all potentially blocking scope locks.
import { randomUUID } from "node:crypto";
import type { SqlExecutor } from "../database.js";

export interface ClockChallenge {
  domain: string;
  authority: string;
  epoch: string;
  nonce: string;
}

// An independent verifier authenticates provenance, challenge, source sequence
// and interval. Bounds must cover the decision instant, including transport delay.
export type VerifiedClock = (challenge: ClockChallenge) => Promise<(ClockChallenge & {
  sequence: bigint; earliestNs: bigint; latestNs: bigint;
}) | null>;

const maxInt64 = (1n << 63n) - 1n;
function counter(value: unknown): value is bigint {
  return typeof value === "bigint" && value >= 0n && value <= maxInt64;
}

export async function checkClockAtDecision(tx: SqlExecutor, domain: string,
  validity: { fromNs: bigint; untilNs: bigint }, verify: VerifiedClock) {
  const deny = (reason: string) => ({ allowed: false as const, reason });
  if (!counter(validity.fromNs) || !counter(validity.untilNs) || validity.fromNs >= validity.untilNs)
    return deny("invalid_validity");
  const result = await tx.query<{authority: string; epoch: string; sequence: string; earliest_ns: string; latest_ns: string; uncertain: boolean}>(
    "SELECT authority, epoch, sequence, earliest_ns, latest_ns, uncertain FROM rp_clock WHERE domain=$1 FOR UPDATE", [domain]);
  const row = result.rows[0];
  if (!row || row.uncertain) return deny("clock_unavailable");
  const challenge = { domain, authority: row.authority, epoch: row.epoch, nonce: randomUUID() };
  const sample = await verify({ ...challenge });
  if (!sample || sample.domain !== domain || sample.authority !== row.authority || sample.epoch !== row.epoch ||
      sample.nonce !== challenge.nonce || !counter(sample.sequence) || !counter(sample.earliestNs) ||
      !counter(sample.latestNs) || sample.earliestNs > sample.latestNs)
    return deny("clock_unavailable");

  // A fresh challenge carrying a non-advancing sequence or a strictly earlier
  // interval contradicts the authority's ordering contract. Persist quarantine.
  if (sample.sequence <= BigInt(row.sequence) || sample.latestNs < BigInt(row.earliest_ns)) {
    await tx.query("UPDATE rp_clock SET uncertain=true WHERE domain=$1", [domain]);
    return deny("clock_rollback");
  }
  if (sample.earliestNs < BigInt(row.latest_ns)) {
    await tx.query(`UPDATE rp_clock SET sequence=$2, earliest_ns=GREATEST(earliest_ns,$3),
      latest_ns=GREATEST(latest_ns,$4) WHERE domain=$1`, [domain, sample.sequence.toString(),
      sample.earliestNs.toString(), sample.latestNs.toString()]);
    return deny("clock_order_unproven");
  }
  await tx.query("UPDATE rp_clock SET sequence=$2, earliest_ns=$3, latest_ns=$4 WHERE domain=$1",
    [domain, sample.sequence.toString(), sample.earliestNs.toString(), sample.latestNs.toString()]);
  if (sample.earliestNs < validity.fromNs || sample.latestNs >= validity.untilNs) return deny("outside_validity");
  return { allowed: true as const };
}
