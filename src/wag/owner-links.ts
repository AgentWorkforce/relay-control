import { randomUUID } from "node:crypto";
import { z } from "zod";
import { recordAudit } from "../admin/audit.js";
import { hashSecret, opaqueToken } from "../crypto.js";
import type { Database, SqlExecutor } from "../database.js";
import { ACCOUNT_SCOPE, type Principal } from "../store.js";
import { httpsIdentifier } from "./assertion.js";
import { registrationRevision, type OwnerLookupRegistration } from "./owner-lookup.js";

export const WORKLOAD_OWNER_LINK_REDEEM_PATH = "/internal/v1/workloads/owner-link/redeem";
export const WORKLOAD_OWNER_LINK_CONFIRM_PAGE = "/cloud/workload-owner-links/confirm";
const CODE_LIFETIME_SECONDS = 120;
const MAX_BROWSER_AUTH_AGE_SECONDS = 300;
const codePattern = /^relay_olc_[A-Za-z0-9_-]{43}$/;
const challenge = z.string().regex(/^[A-Za-z0-9_-]{43}$/);

export const ownerLinkConfig = z.strictObject({
  cloud_origin: z.string().max(2048).refine(value => httpsIdentifier(value) && new URL(value).origin === value),
  credential_sha256: z.string().regex(/^[a-f0-9]{64}$/),
});

const exchangeFields = {
  registration_id: z.uuid(),
  registration_revision: registrationRevision,
  challenge,
};
const confirmSchema = z.strictObject(exchangeFields);
const redeemSchema = z.strictObject({ ...exchangeFields, code: z.string().regex(codePattern) });

export type LinkRegistration = OwnerLookupRegistration & { owner_link: z.infer<typeof ownerLinkConfig> };
type LinkAccount = Pick<Principal, "sessionId" | "userId" | "workspaceId" | "organizationId"> & { accessHash: string };

async function lockPairMember(tx: SqlExecutor, pair: LinkRegistration, ownerId: string) {
  const { rows: [parent] } = await tx.query<{ organization_id: string }>(
    "SELECT organization_id FROM workspaces WHERE id = $1", [pair.workspaceId]);
  if (!parent) return null;
  // Consistent with session writes and workspace deletion: organization,
  // workspace, membership, then the session or the one-time proof.
  const organization = await tx.query("SELECT 1 FROM organizations WHERE id = $1 FOR KEY SHARE", [parent.organization_id]);
  if (!organization.rows.length) return null;
  const workspace = await tx.query(`SELECT 1 FROM workspaces
    WHERE id = $1 AND organization_id = $2 AND relaycast_workspace_id = $3 FOR SHARE`,
  [pair.workspaceId, parent.organization_id, pair.relaycast_workspace]);
  if (!workspace.rows.length) return null;
  const member = await tx.query(`SELECT 1 FROM organization_memberships
    WHERE organization_id = $1 AND user_id = $2 AND role <> 'guest' FOR SHARE`, [parent.organization_id, ownerId]);
  return member.rows.length ? parent.organization_id : null;
}

async function browserIdentity(tx: SqlExecutor, account: LinkAccount, orgId: string) {
  const { rows: [session] } = await tx.query<{ email: string; recent: boolean }>(`
    SELECT u.email, COALESCE(s.browser_authenticated_at BETWEEN
      statement_timestamp() - make_interval(secs => $7) AND statement_timestamp(), false) AS recent
    FROM token_sessions s JOIN users u ON u.id = s.user_id
    WHERE s.id = $1 AND s.access_token_hash = $2 AND s.revoked_at IS NULL AND s.workspace_id = $3
      AND s.user_id = $4 AND s.organization_id = $5 AND $6 = ANY(s.scopes) AND NOT ('mcp:desktop' = ANY(s.scopes))
      AND NOT s.non_personal_sign_in AND s.desktop_exchange_challenge IS NULL AND s.provisioned_by_token_id IS NULL
      AND s.access_token_expires_at > statement_timestamp() FOR SHARE OF s`,
  [account.sessionId, account.accessHash, account.workspaceId, account.userId, orgId, ACCOUNT_SCOPE, MAX_BROWSER_AUTH_AGE_SECONDS]);
  return session;
}

function resultBinding(pair: LinkRegistration) {
  return { registration_id: pair.registration_id, registration_revision: pair.registration_revision,
    iss: pair.issuer, workspace: pair.workspaceId, relaycast_workspace: pair.relaycast_workspace, cloud_origin: pair.owner_link.cloud_origin };
}

export function createWagOwnerLinks(db: Database, pairs: readonly LinkRegistration[]) {
  const byPairId = new Map(pairs.map(pair => [pair.registration_id, pair]));
  const byCredential = new Map<string, LinkRegistration>();
  for (const pair of pairs) {
    if (byCredential.has(pair.owner_link.credential_sha256)) throw new Error("Workload owner link credentials must be unique");
    byCredential.set(pair.owner_link.credential_sha256, pair);
  }

  return {
    async preview(account: LinkAccount, registrationId: string) {
      const pair = byPairId.get(registrationId);
      if (!pair) return null;
      return db.transaction(async tx => {
        const orgId = await lockPairMember(tx, pair, account.userId);
        if (!orgId) return null;
        if (pair.workspaceId !== account.workspaceId) {
          const { rows: [workspace] } = await tx.query<{ name: string }>(
            "SELECT name FROM workspaces WHERE id = $1", [pair.workspaceId]);
          return workspace ? { kind: "switch_workspace" as const, workspaceName: workspace.name } : null;
        }
        if (orgId !== account.organizationId) return null;
        const identity = await browserIdentity(tx, account, orgId);
        return identity ? { kind: "confirm" as const, ...resultBinding(pair), ...identity } : null;
      });
    },

    async confirm(account: LinkAccount, input: unknown) {
      const parsed = confirmSchema.safeParse(input);
      if (!parsed.success) return { status: 400, body: { error: "invalid_request" } };
      const request = parsed.data;
      const pair = byPairId.get(request.registration_id);
      if (!pair || pair.registration_revision !== request.registration_revision || pair.workspaceId !== account.workspaceId) {
        return { status: 404, body: { error: "registration_not_found" } };
      }
      const code = opaqueToken("relay_olc_");
      const result = await db.transaction(async tx => {
        const orgId = await lockPairMember(tx, pair, account.userId);
        if (orgId !== account.organizationId) return "unauthorized" as const;
        const identity = await browserIdentity(tx, account, orgId);
        if (!identity) return "unauthorized" as const;
        if (!identity.recent) return "recent_authentication_required" as const;

        const id = randomUUID();
        // The session lock may have waited past the authentication deadline.
        // Check token and authentication age at the same instant as issuance.
        const proof = await tx.query(`
          INSERT INTO relay_workload_owner_link_codes
            (id, code_hash, registration_id, registration_revision, issuer, workspace_id, relaycast_workspace_id,
             cloud_origin, owner_id, challenge_hash, expires_at)
          SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, proof_clock.at_time + make_interval(secs => $11)
            FROM token_sessions CROSS JOIN (SELECT clock_timestamp() AS at_time) AS proof_clock
            WHERE id = $12 AND access_token_expires_at > proof_clock.at_time
              AND browser_authenticated_at BETWEEN proof_clock.at_time - make_interval(secs => $13) AND proof_clock.at_time
          ON CONFLICT (registration_id, registration_revision, challenge_hash) DO NOTHING RETURNING id`,
        [id, hashSecret(code), pair.registration_id, pair.registration_revision, pair.issuer, pair.workspaceId,
          pair.relaycast_workspace, pair.owner_link.cloud_origin, account.userId, hashSecret(request.challenge), CODE_LIFETIME_SECONDS,
          account.sessionId, MAX_BROWSER_AUTH_AGE_SECONDS]);
        if (!proof.rows.length) {
          const live = await browserIdentity(tx, account, orgId);
          if (!live) return "expired" as const;
          if (!live.recent) return "recent_authentication_required" as const;
          return "challenge_unavailable" as const;
        }
        await recordAudit(tx, { organizationId: orgId, workspaceId: pair.workspaceId,
          actor: { kind: "user", userId: account.userId }, action: "workload_owner_link.confirm", target: id });
        return { email: identity.email };
      });
      if (result === "expired") return { status: 401, body: { error: "unauthorized" } };
      if (result === "unauthorized") return { status: 403, body: { error: result } };
      if (result === "recent_authentication_required") return { status: 403, body: { error: result } };
      if (result === "challenge_unavailable") return { status: 409, body: { error: result } };
      return { status: 201, body: { ...resultBinding(pair), code, owner_label: result.email, expires_in: CODE_LIFETIME_SECONDS } };
    },

    authenticate(token: string | null) {
      if (!token || !/^relay_wlc_[A-Za-z0-9_-]{43}$/.test(token)) return null;
      const pair = byCredential.get(hashSecret(token));
      if (!pair) return null;
      return {
        registrationId: pair.registration_id,
        async redeem(input: unknown) {
          const parsed = redeemSchema.safeParse(input);
          if (!parsed.success) return { status: 400, body: { error: "invalid_request" } };
          const request = parsed.data;
          const refused = { status: 400, body: { error: "invalid_grant" } };
          if (request.registration_id !== pair.registration_id || request.registration_revision !== pair.registration_revision) return refused;
          const redeemed = await db.transaction(async tx => {
            const { rows: [proof] } = await tx.query<{ id: string; owner_id: string }>(`SELECT id, owner_id
              FROM relay_workload_owner_link_codes WHERE code_hash = $1 AND registration_id = $2 AND registration_revision = $3
                AND issuer = $4 AND workspace_id = $5 AND relaycast_workspace_id = $6 AND cloud_origin = $7
                AND challenge_hash = $8 AND redeemed_at IS NULL`,
            [hashSecret(request.code), pair.registration_id, pair.registration_revision, pair.issuer, pair.workspaceId,
              pair.relaycast_workspace, pair.owner_link.cloud_origin, hashSecret(request.challenge)]);
            if (!proof) return null;
            const orgId = await lockPairMember(tx, pair, proof.owner_id);
            if (!orgId) return null;
            const { rows: [owner] } = await tx.query<{ email: string }>("SELECT email FROM users WHERE id = $1", [proof.owner_id]);
            if (!owner) return null;
            const locked = await tx.query("SELECT 1 FROM relay_workload_owner_link_codes WHERE id = $1 AND redeemed_at IS NULL FOR UPDATE", [proof.id]);
            if (!locked.rows.length) return null;
            const used = await tx.query(`UPDATE relay_workload_owner_link_codes SET redeemed_at = clock_timestamp()
              WHERE id = $1 AND expires_at > clock_timestamp() RETURNING id`, [proof.id]);
            if (!used.rows.length) return null;
            await recordAudit(tx, { organizationId: orgId, workspaceId: pair.workspaceId,
              actor: { kind: "service", subject: pair.registration_id }, action: "workload_owner_link.redeem", target: proof.id });
            return { ownerId: proof.owner_id, ownerLabel: owner.email, proofId: proof.id };
          });
          return redeemed ? { status: 200, body: { ...resultBinding(pair), challenge: request.challenge,
            owner_id: redeemed.ownerId, owner_label: redeemed.ownerLabel, proof_id: redeemed.proofId } } : refused;
        },
      };
    },

    async pruneExpired() {
      // A short tombstone outlives the maximum five-minute Cloud challenge.
      await db.query("DELETE FROM relay_workload_owner_link_codes WHERE expires_at <= statement_timestamp() - interval '5 minutes'");
    },
  };
}

export type WagOwnerLinks = ReturnType<typeof createWagOwnerLinks>;
