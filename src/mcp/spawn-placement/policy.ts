import {
  alternativesFor as sharedAlternatives, availableSlots as sharedAvailableSlots, DEFAULT_MEMORY_POLICY, memoryClause,
  rankCandidates, type MemoryAssessment, type MemoryPolicy, type PlacementCandidate, type RankedCandidate,
} from "@agent-relay/spawn-placement";
import type { RelaySpawnTarget } from "../../messaging/relaycast.js";
import { ownerName, why } from "./messages.js";
import { spawnPlacement, type PlacementLoad } from "./parse.js";
import { permission, type SpawnNodeOwner } from "./permission.js";
import { usageLimited, type HarnessUsage } from "./usage.js";

/**
 * Adapter between this server's launch targets and the shared placement
 * policy (`@agent-relay/spawn-placement`, docs/specs/spawn-placement-memory.md).
 * Parsing, permission and wording are this site's; order, memory assessment
 * and alternatives are the shared package's, so Cloud ranks the same way.
 */

export type PlacementKind = "desktop" | "broker";
export type PlacementOwner = { user_id: string; name: string; is_you: boolean };
export type PlacedTarget = {
  target_node: string;
  name: string;
  harnesses: string[];
  available_slots: number | null;
  kind: PlacementKind;
  machine: string;
  owner: PlacementOwner | null;
  allowed: boolean;
  repositories: string[];
  harness_versions: Record<string, string>;
  /**
   * Whether each harness runs spawned agents without permission prompts
   * (the machine owner's full-access setting), where the node says. It
   * decides what an omitted approval_profile comes to only on nodes that
   * advertise `relay:spawn-approval-default:v1`. Where it is off on such a
   * node, where the prompts go is the node's
   * call (the spawning agent, or refused for some harnesses such as
   * opencode), reported at readiness as `prompts_to`. Absent for nodes that
   * do not say.
   */
  full_access?: Record<string, boolean>;
  model_options_supported?: boolean;
  invalid_model_options?: string[];
  model_options_by_harness?: RelaySpawnTarget["modelOptionsByHarness"];
  load: PlacementLoad | null;
  /** Per harness, the subscription usage the node reports; absent when it reports none. */
  usage?: Record<string, HarnessUsage>;
  why: string;
  /** Present unless the memory policy is off: whether this target would take the launch now. */
  admissible?: boolean;
  /** Present unless the memory policy is off. */
  memory?: MemoryAssessment;
};

type Candidate = PlacementCandidate & { placed: PlacedTarget };
export type RankedTarget = RankedCandidate<Candidate>;
export type PlacementOptions = {
  policy?: MemoryPolicy;
  now?: Date;
  /** The harness the caller intends to launch; budgets and admissibility use it. */
  harness?: string | null;
  /** When this server's own in-flight launches to each node were reserved. */
  pending?: ReadonlyMap<string, readonly Date[]>;
};
export type PlacementRanking = { targets: PlacedTarget[]; ranked: RankedTarget[]; policy: MemoryPolicy };

export function availableSlots(target: RelaySpawnTarget): number | null {
  return sharedAvailableSlots(target);
}

function candidate(target: RelaySpawnTarget, owner: SpawnNodeOwner | undefined, userId: string,
  pending: readonly Date[] | undefined): Candidate {
  const placement = spawnPlacement(target.raw);
  const kind: PlacementKind = placement.nodeKind === "desktop" ? "desktop" : "broker";
  const decision = permission(placement, owner, userId);
  const sampled = placement.memory?.observedAt ? Date.parse(placement.memory.observedAt) : NaN;
  // Only launches the sample cannot reflect yet: reserved after it was taken.
  const pendingLaunches = (pending ?? []).filter(at => !Number.isFinite(sampled) || at.getTime() > sampled).length;
  const placed: PlacedTarget = {
    target_node: target.id,
    ...(target.modelOptionsSupported ? { model_options_supported: true } : {}),
    ...(target.invalidModelOptions ? { invalid_model_options: target.invalidModelOptions } : {}),
    ...(target.modelOptionsByHarness ? { model_options_by_harness: target.modelOptionsByHarness } : {}),
    name: target.name,
    harnesses: target.capabilities.map(capability => capability.slice("spawn:".length)),
    available_slots: availableSlots(target),
    kind,
    machine: placement.machine ?? target.name,
    owner: owner ? { user_id: owner.userId, name: ownerName(owner), is_you: owner.userId === userId } : null,
    allowed: decision.allowed,
    repositories: placement.repositories,
    harness_versions: placement.harnessVersions,
    ...(Object.keys(placement.fullAccess).length > 0 ? { full_access: placement.fullAccess } : {}),
    load: placement.load,
    ...(Object.keys(placement.usage).length > 0 ? { usage: placement.usage } : {}),
    why: why(kind, owner, decision),
  };
  return {
    id: target.id, kind, allowed: decision.allowed, isYours: owner?.userId === userId,
    harnesses: placed.harnesses, repositories: placed.repositories,
    maxAgents: target.maxAgents, activeAgents: target.activeAgents, reservedAgents: target.reservedAgents,
    utilization: placement.load?.utilization ?? null, load1m: placement.load?.load_1m ?? null, cpus: placement.load?.cpus ?? null,
    memory: placement.memory, nodeFloorBytes: placement.nodeFloorBytes, pendingLaunches, placed,
  };
}

/*
 * Subscription usage. The pinned `@agent-relay/spawn-placement` does not know
 * usage yet, so this adapter applies it after the shared ranking; the shared
 * package is to take this over (and the parser in ./usage.ts) once it does.
 * Only the requested harness's usage counts: a target whose login for that
 * harness is used up (exhausted, with no reset time or one still ahead) is not
 * admissible and goes after every non-limited target with the same `allowed`.
 */
function limitedFor(entry: RankedTarget, harness: string | null, now: Date): boolean {
  const usage = entry.candidate.placed.usage;
  return harness !== null && !!usage && Object.hasOwn(usage, harness) && usageLimited(usage[harness], now);
}
function limitedClause(entry: RankedTarget, harness: string): string {
  const usage = entry.candidate.placed.usage;
  const until = usage && Object.hasOwn(usage, harness) ? usage[harness]!.limited_until : null;
  return `Its ${harness} subscription is used up${until ? ` until ${until}` : ""}.`;
}
function demoteUsageLimited(ranked: RankedTarget[], harness: string | null, now: Date): RankedTarget[] {
  if (harness === null) return ranked;
  const limited = new Set(ranked.filter(entry => limitedFor(entry, harness, now)));
  if (limited.size === 0) return ranked;
  for (const entry of limited) entry.admissible = false;
  // Stable: the shared order holds within each group; allowed targets stay ahead of not-allowed ones.
  return ranked.map((entry, index) => ({ entry, index }))
    .sort((a, b) => Number(b.entry.candidate.allowed) - Number(a.entry.candidate.allowed) ||
      Number(limited.has(a.entry)) - Number(limited.has(b.entry)) || a.index - b.index)
    .map(item => item.entry);
}

/** Best first, by the shared policy. With the policy off, targets carry no memory fields. */
export function rankTargets(targets: RelaySpawnTarget[], owners: ReadonlyMap<string, SpawnNodeOwner>, userId: string,
  options: PlacementOptions = {}): PlacementRanking {
  const policy = options.policy ?? DEFAULT_MEMORY_POLICY;
  const now = options.now ?? new Date();
  const shared = rankCandidates(targets.map(target => candidate(target, owners.get(target.id), userId, options.pending?.get(target.id))),
    { harness: options.harness ?? null, policy, now });
  const ranked = demoteUsageLimited(shared, options.harness ?? null, now);
  for (const entry of ranked) {
    const limited = limitedFor(entry, options.harness ?? null, now);
    if (policy.mode === "off") {
      // Off keeps memory out of the output, but a used-up login is still reported.
      if (limited) {
        entry.candidate.placed = { ...entry.candidate.placed, why: `${entry.candidate.placed.why} ${limitedClause(entry, options.harness!)}`,
          admissible: false };
      }
      continue;
    }
    const clauses = [memoryClause(entry.memory, options.harness), limited ? limitedClause(entry, options.harness!) : null].filter(Boolean);
    entry.candidate.placed = { ...entry.candidate.placed, ...(clauses.length ? { why: [entry.candidate.placed.why, ...clauses].join(" ") } : {}),
      admissible: entry.admissible, memory: entry.memory };
  }
  return { targets: ranked.map(entry => entry.candidate.placed), ranked, policy };
}

/** Allowed targets that would take the same launch now (and, when memory ranks, have the memory), sharing a repository first. */
export function alternativesFor(ranking: PlacementRanking, harness: string,
  refused: { id: string; repositories?: readonly string[] }): PlacedTarget[] {
  return sharedAlternatives(ranking.ranked, harness, refused).map(entry => entry.candidate.placed);
}
