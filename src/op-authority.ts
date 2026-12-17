import { z } from "zod";
import type { Database } from "./database.js";
import { engineEvidenceClient, type OpAuthority } from "./op-intake.js";

// Always use a fresh primary statement snapshot. The consumed claim must still
// bind this immutable actor to this person in the currently mapped workspace.
const canonicalJoin = `
  FROM op_runtime_enrollments e
  JOIN workspaces w ON w.id=e.workspace_id AND w.organization_id=e.org_id
    AND w.relaycast_workspace_id=e.relay_workspace_id
  JOIN organization_memberships m ON m.organization_id=w.organization_id AND m.user_id=e.owner_id AND m.role<>'guest'
  JOIN users u ON u.id=m.user_id
  JOIN delegation_agent_bindings a ON a.workspace_id=w.id AND a.user_id=u.id
    AND a.relaycast_workspace_id=w.relaycast_workspace_id AND a.agent_id=e.agent_id AND a.claim_id=e.claim_id
  JOIN delegation_claims c ON c.id=a.claim_id AND c.user_id=u.id AND c.workspace_id=w.id
    AND c.agent_id=a.agent_id AND c.consumed_at IS NOT NULL AND c.released_at IS NULL`;
const activeEnrollment = `
  e.enrollment_ref::text=$1 AND e.relay_workspace_id=$2 AND e.revoked_at IS NULL
  AND e.valid_from <= statement_timestamp() AND e.valid_until > statement_timestamp()
  AND NOT pg_is_in_recovery()`;

// The statement timestamp bounds the age of a positive snapshot even if its
// result is delayed between the database and the HTTP responder.
function iso(expression: string) {
  return `to_char((${expression}) AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')`;
}
const binding = `jsonb_build_object(
  'active',true,'principalType','person','enrollmentFamily',e.family_id,
  'ownerId',u.id,'appWorkspaceId',w.id,'workspaceId',w.relaycast_workspace_id,'agentId',a.agent_id,
  'runtimeKey',e.runtime_key,'enrollmentRef',e.enrollment_ref,'revision',e.revision,
  'logicalRuntimeId',e.logical_runtime_id,'translatorId',e.translator_id,
  'validFrom',${iso("e.valid_from")},'validUntil',${iso("least(e.valid_until, statement_timestamp()+interval '60 seconds')")})`;

export function canonicalOpProvider(db: Database, workspaceId: string): Pick<OpAuthority, "enrollment" | "authorizeMessage"> {
  return {
    async enrollment(ref, operation) {
      const result = await db.query<{ record: unknown }>(`
        SELECT ${binding} || jsonb_build_object('epoch',CASE WHEN $3='enroll' THEN e.predecessor_epoch ELSE e.epoch END) AS record
        ${canonicalJoin}
        WHERE ${activeEnrollment} AND ($3='enroll' OR e.epoch IS NOT NULL)`, [ref, workspaceId, operation]);
      return result.rows[0]?.record ?? null;
    },
    async authorizeMessage(q) {
      if (q.workspaceId !== workspaceId) return null;
      // Both records and every canonical dependency are read by the same SQL
      // statement after the independent DM read. No cached authority or liveness updates.
      const result = await db.query<{ enrollment: unknown; grant: unknown }>(`
        SELECT ${binding} || jsonb_build_object('epoch',e.epoch) AS enrollment,
          jsonb_build_object('active',true,'orderingQualified',true,'environment',g.environment,
            'ownerId',d.owner_user_id,'appWorkspaceId',d.workspace_id,'workspaceId',w.relaycast_workspace_id,
            'agentId',d.delegate_agent_id,'hostId',e.logical_runtime_id,'epoch',e.epoch,
            'enrollmentRevision',e.revision,'profile',g.profile,'maxGrantMinutes',g.max_minutes,
            'validFrom',${iso("greatest(g.valid_from,d.created_at)")},
            'validUntil',${iso("least(g.valid_until,d.expires_at,e.valid_until,statement_timestamp()+interval '60 seconds')")}) AS grant
        ${canonicalJoin}
        JOIN op_runtime_profile_grants g ON g.enrollment_ref=e.enrollment_ref
        JOIN delegation_grants d ON d.id=g.delegation_id AND d.workspace_id=w.id AND d.organization_id=w.organization_id
          AND d.owner_user_id=u.id AND d.delegate_agent_id=a.agent_id
        WHERE ${activeEnrollment} AND e.agent_id=$3 AND e.epoch=$4 AND e.revision::text=$5 AND g.profile=$6
          AND e.epoch_bound_at <= $7::timestamptz AND e.valid_from <= $7::timestamptz AND c.consumed_at <= $7::timestamptz
          AND $7::timestamptz <= $9::timestamptz
          AND $8::timestamptz BETWEEN statement_timestamp()-interval '60 seconds' AND statement_timestamp()
          AND $9::timestamptz BETWEEN statement_timestamp()-interval '60 seconds' AND statement_timestamp()
          AND g.revoked_at IS NULL AND g.valid_from <= statement_timestamp() AND g.valid_until > statement_timestamp()
          AND coalesce(d.kind,'delegate')='delegate' AND d.trust_rule_id IS NULL
          AND d.created_auth_method IN ('session','desktop_bearer') AND d.status='active' AND d.revoked_at IS NULL AND d.created_at <= statement_timestamp()
          AND d.expires_at > statement_timestamp()`,
        [q.enrollmentRef, workspaceId, q.agentId, q.epoch, q.revision, q.profile, q.acceptedAt, q.observedAt, q.localObservedAt]);
      return result.rows[0] ?? null;
    },
  };
}

const secret = z.string().min(32).max(4096).regex(/^[!-~]+$/);
const config = z.object({
  OP_ENGINE_ORIGIN: z.string(), OP_ENGINE_WORKSPACE: z.string().regex(/^[!-~]{1,255}$/),
  OP_BROKER_ACTOR: z.string().regex(/^[0-9]{6,32}$/), OP_ENGINE_OBSERVER_TOKEN: secret,
  OP_ENGINE_RESOLVER_TOKEN: secret, OP_GATE_RESOLVER_TOKEN: secret, OP_BROKER_VERIFIER_TOKEN: secret,
});

export function composeOpAuthority(env: NodeJS.ProcessEnv, audience: string, db: Database, fetchImpl = fetch): OpAuthority | undefined {
  if (env.OP_AUTHORITY_ENABLED === undefined || env.OP_AUTHORITY_ENABLED === "false") return undefined;
  const parsed = config.safeParse(env);
  if (env.OP_AUTHORITY_ENABLED !== "true" || !parsed.success) throw new Error("invalid OP authority configuration");
  const c = parsed.data;
  const credentials = [c.OP_ENGINE_OBSERVER_TOKEN,c.OP_ENGINE_RESOLVER_TOKEN,c.OP_GATE_RESOLVER_TOKEN,c.OP_BROKER_VERIFIER_TOKEN];
  if (new Set(credentials).size !== credentials.length || !audience.startsWith("https://") || new URL(audience).origin !== audience ||
      credentials.some(token => /^(?:sh_|rw_|rk_)/.test(token) && token !== c.OP_ENGINE_OBSERVER_TOKEN)) {
    throw new Error("invalid OP authority service bindings");
  }
  return {
    callers: [
      { caller: "engine", purpose: "op-runtime-enrollment:resolve", audience, token: c.OP_ENGINE_RESOLVER_TOKEN },
      { caller: "gate", purpose: "op-runtime-enrollment:resolve", audience, token: c.OP_GATE_RESOLVER_TOKEN },
      { caller: "broker", purpose: "credential-intake:verify", audience, token: c.OP_BROKER_VERIFIER_TOKEN },
    ],
    ...canonicalOpProvider(db, c.OP_ENGINE_WORKSPACE),
    ...engineEvidenceClient({ origin: c.OP_ENGINE_ORIGIN, workspaceId: c.OP_ENGINE_WORKSPACE,
      brokerAgentId: c.OP_BROKER_ACTOR, observerToken: c.OP_ENGINE_OBSERVER_TOKEN }, fetchImpl),
  };
}
