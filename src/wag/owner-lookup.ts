import { z } from "zod";
import { hashSecret } from "../crypto.js";
import { httpsIdentifier } from "./assertion.js";
import type { WagAuthority } from "./authority.js";

export const WORKLOAD_OWNER_LOOKUP_PATH = "/internal/v1/workloads/owner-lookup";
export const WORKLOAD_OWNER_LOOKUP_MAX_AGE_SECONDS = 30;

const relayId = z.string().min(1).max(200).regex(/^[\x21-\x7e]+$/);
const httpsUri = z.string().max(2048).refine(httpsIdentifier);
export const registrationRevision = z.number().int().min(1).max(2_147_483_647);

export const ownerLookupConfig = z.strictObject({
  registration_id: z.uuid(),
  registration_revision: registrationRevision,
  relaycast_workspace: relayId,
  resource: httpsUri,
  credential_sha256: z.string().regex(/^[a-f0-9]{64}$/),
});

const lookupRequest = z.strictObject({
  registration_id: z.uuid(),
  registration_revision: registrationRevision,
  iss: httpsUri,
  sub: z.uuid(),
  relaycast_workspace: relayId,
  relaycast_agent: relayId,
});

export type OwnerLookupRegistration = z.infer<typeof ownerLookupConfig> & {
  issuer: string;
  workspaceId: string;
};

export function createWagOwnerLookup(
  registrations: readonly OwnerLookupRegistration[],
  authority: Pick<WagAuthority, "resolveMessageSenderOwner">,
) {
  const byCredential = new Map<string, OwnerLookupRegistration>();
  const pairIds = new Set<string>();
  for (const registration of registrations) {
    if (byCredential.has(registration.credential_sha256) || pairIds.has(registration.registration_id)) {
      throw new Error("Workload owner lookup registrations and credentials must be unique");
    }
    byCredential.set(registration.credential_sha256, registration);
    pairIds.add(registration.registration_id);
  }

  return function authenticate(token: string | null) {
    if (!token || !/^relay_wol_[A-Za-z0-9_-]{43}$/.test(token)) return null;
    const registration = byCredential.get(hashSecret(token));
    if (!registration) return null;

    return {
      registrationId: registration.registration_id,
      async resolve(input: unknown) {
        const parsed = lookupRequest.safeParse(input);
        if (!parsed.success) return { status: 400, body: { error: "invalid_request" } };
        const lookup = parsed.data;
        const inactive = { status: 200, body: { active: false } };
        if (lookup.registration_id !== registration.registration_id ||
            lookup.registration_revision !== registration.registration_revision ||
            lookup.iss !== registration.issuer || lookup.relaycast_workspace !== registration.relaycast_workspace) return inactive;

        // The validity window starts before the live read, so database delay cannot extend it.
        const checkedAt = Math.floor(Date.now() / 1000);
        const ownerId = await authority.resolveMessageSenderOwner({
          issuer: lookup.iss,
          subject: lookup.sub,
          workspaceId: registration.workspaceId,
          relayWorkspaceId: lookup.relaycast_workspace,
          relayAgentId: lookup.relaycast_agent,
          resource: registration.resource,
        });
        if (!ownerId) return inactive;
        const expiresAt = checkedAt + WORKLOAD_OWNER_LOOKUP_MAX_AGE_SECONDS;
        if (Date.now() >= expiresAt * 1000) return { status: 503, body: { error: "temporarily_unavailable" } };
        return {
          status: 200,
          body: { active: true, ...lookup, workspace: registration.workspaceId, owner_id: ownerId,
            checked_at: checkedAt, expires_at: expiresAt },
        };
      },
    };
  };
}

export type WagOwnerLookup = ReturnType<typeof createWagOwnerLookup>;
