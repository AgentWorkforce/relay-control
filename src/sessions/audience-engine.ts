import type { TeamlessAudience } from "./audience-decision.js";
import { memberGroups } from "./member-groups.js";
import type { Database, SqlExecutor } from "../database.js";
import { teamGroupsFor } from "../teams/directory-sync.js";
import {
  allowedActors,
  carriesTag,
  deferObligation,
  dueObligations,
  markProven,
  proofMatches,
  setIntentState,
  supersede,
  whileCurrent,
  type Intent,
  type Obligation,
} from "./audience-ledger.js";
import { cardOf, intersect, isPrivate, isSubset, normalize, privateOf, samePolicy, type Card, type Policy } from "./audience-policy.js";
import { refusalOf, type HistoryRow, type NarrowBody, type ServiceReply, type ServiceWriters } from "./audience-writers.js";

/**
 * Drives the ledger's remote work (docs/proposals/session-created-v1-control.md): the one default
 * write, and recovery of every open obligation through relaygate's deny-only writer. Recovery never
 * acts as the person and never grants. Nothing here holds a row lock across I/O.
 */

export type DirectoryView = { gidOf: Map<string, number>; directoryVersion: number };

export type AudienceEngineDeps = {
  db: Database;
  writers: ServiceWriters;
  /** Publish the workspace directory and return relaygate's gid view; null when it could not. */
  directory: (workspaceId: string) => Promise<DirectoryView | null>;
  /** How long a sent default with no trace stays open before the intent is left `unresolved`. */
  unresolvedAfterMs?: number;
  /** What `single_team` gives this organization's member who is in no team. Absent: the workspace. */
  teamless?: (organizationId: string) => TeamlessAudience;
  log?: (event: string, fields: Record<string, unknown>) => void;
};

type Plan = { obligation: Obligation; intent: Intent; lastError: string | null };

const DEFAULTS_ACTOR = "svc:session-defaults";

async function lastErrorOf(tx: SqlExecutor, id: number): Promise<string | null> {
  const { rows } = await tx.query<{ last_error: string | null }>("SELECT last_error FROM session_audience_obligations WHERE id = $1", [id]);
  return rows[0]?.last_error ?? null;
}

/**
 * The session exists outside this workspace, by relaygate's own codes only. Anything else (a bare
 * 404 from a gate without the writer routes, say) is not proof of anything.
 */
function outOfWorkspace(status: number, refusal: ReturnType<typeof refusalOf>): string | null {
  if (status === 404 && refusal.code === "relaygate_not_found" && refusal.detail === "other_workspace") return "other_workspace";
  if (status === 409 && refusal.code === "relaygate_conflict" && refusal.detail === "unscoped") return "unscoped";
  return null;
}

/** A default's read-back: group and other cleared, exactly the requested read grants, no person. */
function defaultLanded(card: Card, gids: number[] | null): boolean {
  const { policy } = card;
  return policy.mode[1] === "0" && policy.mode[2] === "0" && policy.users.length === 0 &&
    policy.acl.length === (gids?.length ?? 1) && new Set(policy.acl.map(g => g.gid)).size === policy.acl.length &&
    policy.acl.every(g => g.perm === "r" && (!gids || gids.includes(g.gid)));
}

export class AudienceEngine {
  readonly #deps: AudienceEngineDeps;
  constructor(deps: AudienceEngineDeps) {
    this.#deps = deps;
  }

  #log(event: string, fields: Record<string, unknown>) {
    this.#deps.log?.(event, fields);
  }

  /** The directory group a decision names: the team's synced group, or the workspace members group. */
  async #groupFor(intent: Intent, workspaceId: string): Promise<string | null> {
    if (intent.decision === "teams") {
      const teamId = intent.decisionInputs?.teamId;
      return typeof teamId === "string" ? (await teamGroupsFor(this.#deps.db, workspaceId)).get(teamId) ?? null : null;
    }
    if (intent.decision === "workspace") {
      const { rows } = await this.#deps.db.query<{ group_id: string }>(
        `SELECT m.group_id FROM workspace_member_directory_groups m
           JOIN workspace_directory_groups g ON g.workspace_id = m.workspace_id AND g.group_id = m.group_id AND g.active
          WHERE m.workspace_id = $1`,
        [workspaceId],
      );
      return rows[0]?.group_id ?? null;
    }
    return null;
  }

  /**
   * Step 3, "Write, once". The POST goes out only after `sent_at` commits under the lock, so it is
   * never sent twice. The one exception: relaygate refused on the directory before writing, and
   * one new attempt follows with the re-read directory.
   */
  async driveDefault(obligationId: number): Promise<void> {
    const plan = await whileCurrent(this.#deps.db, obligationId, async (tx, intent, obligation): Promise<Plan | null> =>
      obligation.kind === "default_write" ? { obligation, intent, lastError: await lastErrorOf(tx, obligationId) } : null);
    if (!plan) return;
    const { obligation, intent } = plan;
    const retry = plan.lastError === "directory_retry";
    if (obligation.sentAt && !retry) return;
    const key = obligation.key;
    const userId = intent.decisionInputs?.creatorUserId;
    const endPrivate = (why: string) => whileCurrent(this.#deps.db, obligationId, async (tx) => {
      await setIntentState(tx, key, "private", why);
      await supersede(tx, obligationId, why);
    });
    if (typeof userId !== "string") return void await endPrivate("no_creator");
    // Decided before the organization was gated, or by an older release: the same rule holds for a write not yet sent.
    if (intent.decision === "workspace" && intent.decisionInputs?.reason === "no_team" &&
        this.#deps.teamless?.(key.orgId) === "private") return void await endPrivate("no_team");
    const frozen = intent.decisionInputs?.groupIds;
    const targets: string[] = [];
    if (frozen !== undefined) {
      if (process.env.CONTROL_ALL_TEAMS !== "true" || !Array.isArray(frozen) || !frozen.length || frozen.length > 64 ||
          typeof intent.decisionInputs?.acceptedAt !== "string") return void await endPrivate("all_teams_unavailable");
      const eligible = await memberGroups(this.#deps.db, key.workspaceId, userId, true, intent.decisionInputs.acceptedAt);
      if (!frozen.every(id => eligible.some(g => g.group_id === id))) return void await endPrivate("membership_changed");
      targets.push(...frozen);
    } else {
      const groupId = await this.#groupFor(intent, key.workspaceId);
      if (!groupId) return void await endPrivate("no_directory_group");
      targets.push(groupId);
    }
    const view = await this.#deps.directory(key.workspaceId);
    if (!view) {
      if (!obligation.sentAt) await whileCurrent(this.#deps.db, obligationId, (tx) => deferObligation(tx, obligationId, { error: "directory_unavailable" }));
      return;
    }
    const gids: number[] = [];
    for (const target of targets) {
      const gid = target && view.gidOf.get(target.toLowerCase());
      if (typeof gid !== "number" || gids.includes(gid)) return void await endPrivate("no_directory_gid");
      gids.push(gid);
    }

    const send = await whileCurrent(this.#deps.db, obligationId, async (tx) => {
      // Recheck after directory publication, including on a directory retry.
      if (frozen !== undefined) {
        const eligible = await tx.query(
          `SELECT 1 FROM organization_memberships WHERE organization_id=$1 AND user_id=$2
            AND role IN ('member','admin') FOR SHARE`, [key.orgId, userId]);
        if (!eligible.rows.length) {
          await setIntentState(tx, key, "private", "creator_role_changed");
          await supersede(tx, obligationId, "creator_role_changed");
          return false;
        }
      }
      const { rows } = await tx.query(
        `UPDATE session_audience_obligations SET sent_at = now(), attempts = attempts + 1, last_error = $2,
            proof_policy = NULL
          WHERE id = $1 AND (sent_at IS NULL OR last_error = 'directory_retry') RETURNING 1`,
        [obligationId, retry ? "directory_retried" : null],
      );
      if (rows.length) await tx.query(
        `UPDATE session_audience_init SET decision_inputs = decision_inputs || jsonb_build_object('sentGids', $4::int[])
          WHERE org_id=$1 AND workspace_id=$2 AND canonical_session_id=$3`,
        [key.orgId, key.workspaceId, key.sessionId, gids]);
      return rows.length > 0;
    });
    if (!send) return;
    const reply = await this.#deps.writers.writeDefault(key.sessionId, {
      workspaceId: key.workspaceId,
      userId,
      expectedVersion: 0,
      expectedDirectoryVersion: view.directoryVersion,
      ...(gids.length === 1 ? { directoryGid: gids[0]! } : { directoryGids: gids }),
      reason: obligation.reason,
    });
    await this.#onDefaultReply(obligation, reply, gids, retry);
  }

  async #onDefaultReply(obligation: Obligation, reply: ServiceReply, gids: number[], retried: boolean): Promise<void> {
    const id = obligation.id;
    const key = obligation.key;
    if (reply.kind !== "response") {
      // Lost: maybe applied. Recovery proves it from history; the write is never sent again.
      await whileCurrent(this.#deps.db, id, (tx) => deferObligation(tx, id, { error: reply.kind === "lost" ? reply.why : "not_configured" }));
      return;
    }
    if (reply.status === 200) {
      const card = cardOf(reply.body);
      await whileCurrent(this.#deps.db, id, async (tx) => {
        if (card && card.version >= 1 && defaultLanded(card, gids)) {
          await tx.query("UPDATE session_audience_obligations SET proof_policy = $2::jsonb WHERE id = $1", [id, JSON.stringify(card.policy)]);
          await markProven(tx, obligation, card.version);
          await setIntentState(tx, key, "applied");
        } else {
          await deferObligation(tx, id, { error: "unreadable_200" });
        }
      });
      return;
    }
    const refusal = refusalOf(reply.body);
    const detail = refusal.detail;
    await whileCurrent(this.#deps.db, id, async (tx) => {
      if (refusal.code === "relaygate_not_found" && detail === "missing") {
        await setIntentState(tx, key, "private", "not_in_gate");
        return supersede(tx, id, "not_in_gate");
      }
      if (detail === "tombstoned") {
        await setIntentState(tx, key, "suppressed", "tombstoned");
        return supersede(tx, id, "tombstoned");
      }
      if (detail === "directory_stale" || detail === "directory_expired") {
        if (retried) {
          await setIntentState(tx, key, "private", detail);
          return supersede(tx, id, detail);
        }
        // Refused before writing, so the first attempt cannot land later: one new attempt.
        await tx.query("UPDATE session_audience_obligations SET last_error = 'directory_retry' WHERE id = $1", [id]);
        return;
      }
      if (refusal.code === "relaygate_conflict" && refusal.currentVersion !== null && !detail) {
        await setIntentState(tx, key, "manual", "someone_wrote_first");
        return supersede(tx, id, "someone_wrote_first");
      }
      if (detail && ["override", "not_uploader", "not_member", "unscoped", "not_untouched", "other_workspace", "not_a_directory_group"].includes(detail)) {
        await setIntentState(tx, key, "private", detail);
        return supersede(tx, id, detail);
      }
      // A 400 without a known detail is a Control bug: left open and reported.
      this.#log("session_audience.default_refused", { obligation: id, status: reply.status, code: refusal.code, detail });
      await deferObligation(tx, id, { error: `refused:${refusal.code ?? reply.status}:${detail ?? ""}`.slice(0, 200) });
    });
    if (detail === "directory_stale" || detail === "directory_expired") {
      if (!retried) await this.driveDefault(id);
    }
  }

  /** Recover one obligation. Returns without I/O when it is superseded, proven or not current. */
  async recover(obligationId: number): Promise<void> {
    const plan = await whileCurrent(this.#deps.db, obligationId, async (tx, intent, obligation) => ({ intent, obligation }));
    if (!plan) {
      // Not current: superseded obligations are dropped without any I/O.
      await this.#deps.db.query(
        `UPDATE session_audience_obligations o SET superseded_at = now(), last_error = coalesce(o.last_error, 'not_current')
           FROM session_audience_init i
          WHERE o.id = $1 AND o.proven_at IS NULL AND o.superseded_at IS NULL
            AND i.org_id = o.org_id AND i.workspace_id = o.workspace_id AND i.canonical_session_id = o.canonical_session_id
            AND i.revision <> o.revision`,
        [obligationId],
      );
      return;
    }
    const { obligation } = plan;
    if (obligation.kind === "default_write") return this.#recoverDefault(obligation);
    return this.#recoverDeny(obligation);
  }

  async #proofRow(which: "recovery" | "defaults", obligation: Obligation): Promise<HistoryRow | null | "unreadable"> {
    const rows = await this.#deps.writers.history(which, obligation.key.sessionId, obligation.key.workspaceId);
    if (!rows) return "unreadable";
    const actors = allowedActors(obligation);
    const ours = rows.filter((row) => carriesTag(row.reason, obligation.reason) && row.actorName !== null && actors.includes(row.actorName) && row.version >= 1);
    return ours.at(-1) ?? null;
  }

  async #recoverDefault(obligation: Obligation): Promise<void> {
    const lastError = await lastErrorOf(this.#deps.db, obligation.id);
    // Never sent, or refused on the directory before writing (one new attempt is still due).
    if (!obligation.sentAt || lastError === "directory_retry") return this.driveDefault(obligation.id);
    const id = obligation.id;
    const key = obligation.key;
    // The card first, then history: a default landing between the two reads is then seen in history.
    const read = await this.#deps.writers.read("defaults", key.sessionId, key.workspaceId);
    const row = await this.#proofRow("defaults", obligation);
    if (row === "unreadable" || read.kind !== "response") {
      return void await whileCurrent(this.#deps.db, id, (tx) => deferObligation(tx, id, { error: "unreadable" }));
    }
    const card = read.status === 200 ? cardOf(read.body) : null;
    const refusal = refusalOf(read.body);
    await whileCurrent(this.#deps.db, id, async (tx, intent) => {
      const sent = intent.decisionInputs?.sentGids;
      if (read.status === 404 && refusal.code === "relaygate_not_found" && refusal.detail === "missing") {
        await setIntentState(tx, key, "private", "not_in_gate");
        return supersede(tx, id, "not_in_gate");
      }
      if (!card) return deferObligation(tx, id, { error: `read_${read.status}` });
      // A default that landed between the card read and the history read: look again later.
      if (row && row.version > card.version) return deferObligation(tx, id, { error: "read_race" });
      if (row && card.version === row.version && defaultLanded(card, Array.isArray(sent) ? sent : null)) {
        await tx.query("UPDATE session_audience_obligations SET proof_policy = $2::jsonb WHERE id = $1", [id, JSON.stringify(card.policy)]);
        await markProven(tx, obligation, card.version);
        return setIntentState(tx, key, "applied");
      }
      if (row || card.version > 0) {
        // Our write was overwritten, or someone else wrote first: either way not ours to prove.
        await setIntentState(tx, key, "manual", row ? "overwritten" : "someone_wrote_first");
        return supersede(tx, id, row ? "overwritten" : "someone_wrote_first");
      }
      // Version 0 and no trace: the POST may still be in flight. Never retried.
      await setIntentState(tx, key, "unresolved", "no_trace");
      if (Date.now() - obligation.sentAt!.getTime() > (this.#deps.unresolvedAfterMs ?? 3_600_000)) {
        return supersede(tx, id, "unresolved");
      }
      return deferObligation(tx, id, { error: "no_trace", seenVersion: 0 });
    });
  }

  /** A fence or revoke: prove it, or write through the deny-only writer and prove that. */
  async #recoverDeny(obligation: Obligation, round = 0): Promise<void> {
    const id = obligation.id;
    const key = obligation.key;
    const writers = this.#deps.writers;
    const read = await writers.read("recovery", key.sessionId, key.workspaceId);
    if (read.kind !== "response") return void await whileCurrent(this.#deps.db, id, (tx) => deferObligation(tx, id, { error: "unreadable" }));
    const refusal = refusalOf(read.body);

    // Relaygate has no session by this id in this workspace.
    if (read.status === 200 && (read.body as { tombstone?: unknown })?.tombstone === true) {
      return this.#proveTombstone(obligation);
    }
    if (read.status === 404 && refusal.code === "relaygate_not_found" && refusal.detail === "missing") {
      if (obligation.kind === "fence") {
        // The person's change never reached a session; Control alone writes defaults, and the fence blocks it.
        return void await whileCurrent(this.#deps.db, id, (tx) => supersede(tx, id, "not_in_gate").then(() =>
          tx.query("UPDATE session_audience_obligations SET share_outcome = coalesce(share_outcome, 'failed') WHERE id = $1", [id])).then(() => undefined));
      }
      const tomb = await writers.tombstone(key.sessionId, { workspaceId: key.workspaceId, expectedVersion: 0, reason: obligation.reason });
      return this.#onTombstone(obligation, tomb, round);
    }
    const outside = outOfWorkspace(read.status, refusal);
    if (outside) return this.#outOfWorkspace(obligation, outside);
    const card = read.status === 200 ? cardOf(read.body) : null;
    if (!card) return void await whileCurrent(this.#deps.db, id, (tx) => deferObligation(tx, id, { error: `read_${read.status}` }));

    // Proven already? A write by an allowed actor with this revision's reason, and the read-back after it.
    const row = await this.#proofRow("recovery", obligation);
    if (row === "unreadable") return void await whileCurrent(this.#deps.db, id, (tx) => deferObligation(tx, id, { error: "history_unreadable" }));
    if (row && card.version === row.version && proofMatches(obligation, card)) {
      return void await whileCurrent(this.#deps.db, id, (tx) => markProven(tx, obligation, card.version));
    }

    // What to write now, recomputed against the policy just read.
    const write = this.#denyWrite(obligation, card);
    const stored = await whileCurrent(this.#deps.db, id, async (tx) => {
      await tx.query(
        `UPDATE session_audience_obligations SET proof_policy = $2::jsonb, last_seen_version = $3,
            share_outcome = coalesce(share_outcome, $4) WHERE id = $1`,
        [id, write.proof ? JSON.stringify(write.proof) : null, card.version, write.shareFailed ? "failed" : null],
      );
      return true;
    });
    if (!stored) return;
    const body: NarrowBody = { workspaceId: key.workspaceId, expectedVersion: card.version, reason: obligation.reason, ...write.body };
    const reply = await writers.narrow(key.sessionId, body);
    if (reply.kind !== "response") return void await whileCurrent(this.#deps.db, id, (tx) => deferObligation(tx, id, { error: reply.kind === "lost" ? reply.why : "not_configured" }));
    if (reply.status === 200) {
      const after = cardOf(reply.body);
      const proofOb = { ...obligation, proofPolicy: write.proof };
      return void await whileCurrent(this.#deps.db, id, async (tx) => {
        if (after && after.version >= 1 && proofMatches(proofOb, after)) return markProven(tx, obligation, after.version);
        return deferObligation(tx, id, { error: "unreadable_200" });
      });
    }
    const answer = refusalOf(reply.body);
    if (reply.status === 404 && answer.code === "relaygate_not_found" && answer.detail === "missing") {
      return round < 2 ? this.#recoverDeny(obligation, round + 1) : undefined;
    }
    const outsideNow = outOfWorkspace(reply.status, answer);
    if (outsideNow) return this.#outOfWorkspace(obligation, outsideNow);
    // A newer version, or a policy reload between read and write: re-read and recompute.
    if ((reply.status === 409 && answer.currentVersion !== null) || (reply.status === 403 && answer.detail === "not_a_subset")) {
      if (round < 3) return this.#recoverDeny(obligation, round + 1);
      return void await whileCurrent(this.#deps.db, id, (tx) => deferObligation(tx, id, { error: answer.detail ?? "conflict" }));
    }
    this.#log("session_audience.narrow_refused", { obligation: id, status: reply.status, code: answer.code, detail: answer.detail });
    await whileCurrent(this.#deps.db, id, (tx) => deferObligation(tx, id, { error: `refused:${answer.code ?? reply.status}:${answer.detail ?? ""}`.slice(0, 200) }));
  }

  /**
   * The deny-only write toward this obligation's target, against the current policy:
   * - revoke: private, owner digit kept (a same-policy fence when already private);
   * - fence, target equal: a same-policy fence; target a subset: narrow to it;
   * - fence, target would widen (or a reset): share failed, and the intersection instead.
   */
  #denyWrite(obligation: Obligation, card: Card): { body: Partial<NarrowBody>; proof: Policy; shareFailed: boolean } {
    const current = card.policy;
    const toward = (proof: Policy, shareFailed: boolean) => ({
      body: samePolicy(proof, current) ? { fence: true as const } : { mode: proof.mode, acl: proof.acl, users: proof.users },
      proof,
      shareFailed,
    });
    if (obligation.kind === "revoke") return toward(isPrivate(current) ? normalize(current) : privateOf(current), false);
    const target = obligation.target;
    if (!target || "reset" in target) return toward(normalize(current), true);
    const wanted = { ...target.policy, gid: current.gid, label: current.label };
    if (samePolicy(wanted, current)) return toward(normalize(current), false);
    if (isSubset(wanted, current)) return toward(normalize(wanted), false);
    return toward(intersect(wanted, current), true);
  }

  async #onTombstone(obligation: Obligation, reply: ServiceReply, round: number): Promise<void> {
    const id = obligation.id;
    if (reply.kind !== "response") return void await whileCurrent(this.#deps.db, id, (tx) => deferObligation(tx, id, { error: "tombstone_lost" }));
    const answer = refusalOf(reply.body);
    if (reply.status === 200) return this.#proveTombstone(obligation);
    if (reply.status === 409 && answer.code === "relaygate_conflict" && answer.detail === "exists") {
      if (answer.scope === "in_workspace") return round < 2 ? this.#recoverDeny(obligation, round + 1) : undefined;
      if (answer.scope === "other_workspace" || answer.scope === "unscoped") return this.#outOfWorkspace(obligation, answer.scope);
    }
    if (answer.currentVersion !== null && round < 3) {
      const again = await this.#deps.writers.tombstone(obligation.key.sessionId, {
        workspaceId: obligation.key.workspaceId, expectedVersion: answer.currentVersion, reason: obligation.reason,
      });
      return this.#onTombstone(obligation, again, round + 1);
    }
    await whileCurrent(this.#deps.db, id, (tx) => deferObligation(tx, id, { error: `tombstone:${answer.code ?? reply.status}` }));
  }

  /** Proven from a tombstone row with this revision's reason and a GET at that version or later. */
  async #proveTombstone(obligation: Obligation): Promise<void> {
    const id = obligation.id;
    const rows = await this.#deps.writers.history("recovery", obligation.key.sessionId, obligation.key.workspaceId);
    const read = await this.#deps.writers.read("recovery", obligation.key.sessionId, obligation.key.workspaceId);
    const tomb = read.kind === "response" && read.status === 200 ? (read.body as { tombstone?: unknown; version?: unknown }) : null;
    const version = tomb?.tombstone === true && Number.isSafeInteger(tomb.version) ? (tomb.version as number) : null;
    const ours = rows?.filter((row) => carriesTag(row.reason, obligation.reason) && row.actorName === "svc:session-recovery").at(-1);
    await whileCurrent(this.#deps.db, id, async (tx) => {
      if (obligation.kind === "revoke" && ours && version !== null && version >= ours.version) return markProven(tx, obligation, version);
      return deferObligation(tx, id, { error: "tombstone_unproven" });
    });
  }

  /**
   * The session exists but is outside this workspace (other_workspace, unscoped). For a revoke that is
   * proof: the defaults writer can never scope it here at version 0. A fence goes to an administrator.
   */
  async #outOfWorkspace(obligation: Obligation, why: string): Promise<void> {
    const id = obligation.id;
    await whileCurrent(this.#deps.db, id, async (tx) => {
      if (obligation.kind === "revoke") {
        await tx.query("UPDATE session_audience_obligations SET last_error = $2 WHERE id = $1", [id, `out_of_workspace:${why}`]);
        return markProven(tx, obligation, 0);
      }
      return deferObligation(tx, id, { needsAdmin: why, error: why });
    });
  }

  /** One pass over due obligations. Returns how many were attempted. */
  async runDue(limit = 50): Promise<number> {
    const ids = await dueObligations(this.#deps.db, limit);
    for (const id of ids) {
      try {
        await this.recover(id);
      } catch (error) {
        this.#log("session_audience.recover_failed", { obligation: id, error: error instanceof Error ? error.message : String(error) });
      }
    }
    return ids.length;
  }
}
