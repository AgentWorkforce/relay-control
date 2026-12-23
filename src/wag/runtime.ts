import { createPrivateKey } from "node:crypto";
import { readFile } from "node:fs/promises";
import { z } from "zod";
import type { SelfhostConfig } from "../config.js";
import { hashSecret } from "../crypto.js";
import type { Database } from "../database.js";
import { WagIssuer, WagVerifier, httpsIdentifier, localEs256Signer, parseScopes } from "./assertion.js";
import { WagAuthority, WORKLOAD_MESSAGE_SEND_SCOPE } from "./authority.js";
import { createWagIntrospectionCredentials } from "./introspection-credentials.js";
import { createWagOAuth } from "./oauth.js";
import { createWagOwnerLookup, ownerLookupConfig, type OwnerLookupRegistration } from "./owner-lookup.js";
import { createWagOwnerLinks, ownerLinkConfig, type LinkRegistration } from "./owner-links.js";
import { createWagSpawnBroker } from "./spawn-broker.js";
import { PostgresWagStore, type WorkloadRevocation } from "./store.js";

const keyId = z.string().min(1).max(200).regex(/^[\x21-\x7e]+$/);
const publicKey = z.strictObject({
  kid: keyId,
  kty: z.literal("EC"),
  crv: z.literal("P-256"),
  alg: z.literal("ES256"),
  use: z.literal("sig"),
  x: z.string(),
  y: z.string(),
});
const scope = z.string().refine(value => parseScopes(value)?.[0] === value);
const registration = z.strictObject({
  workspace_id: z.uuid().transform(id => id.toLowerCase()),
  signing_key_file: z.string().min(1),
  kid: keyId,
  previous_keys: z.array(publicKey).max(8).default([]),
  permission_tier: keyId,
  resources: z.record(z.string().refine(httpsIdentifier), z.array(scope).min(1).max(64)),
  owner_lookup: ownerLookupConfig.extend({ owner_link: ownerLinkConfig.optional() }).optional(),
});
const registrations = z.array(registration).min(1);
const runtimeConfig = z.union([registrations, z.strictObject({
  issuers: registrations,
  introspection_credentials: z.record(
    z.string().refine(httpsIdentifier),
    z.array(z.string().regex(/^[a-f0-9]{64}$/)).min(1).max(2),
  ).default({}),
})]);

export async function loadWorkloadRuntime(
  path: string | undefined,
  config: Pick<SelfhostConfig, "publicBaseUrl" | "relaygatePublicUrl" | "introspectSecret" | "relaycastPublicUrl">,
  db: Database,
  readText = (filename: string) => readFile(filename, "utf8"),
) {
  if (!path) return undefined;
  if (!config.relaygatePublicUrl || !config.introspectSecret) {
    throw new Error("WAG needs Control's gate-only node enrollment and internal token introspection");
  }
  const control = new URL(config.publicBaseUrl);
  if (control.protocol !== "https:") throw new Error("WAG needs an HTTPS Control origin");
  const audience = control.origin + "/oauth/workload";
  const source = runtimeConfig.parse(JSON.parse(await readText(path)) as unknown);
  const configured = Array.isArray(source) ? source : source.issuers;
  const ownerLookupRegistrations: OwnerLookupRegistration[] = [];
  const ownerLinkRegistrations: LinkRegistration[] = [];
  const policies = new Map<string, {
    issuer: WagIssuer; permissionTier: string; scopes: string[]; resources: Record<string, string[]>;
  }>();

  for (const entry of configured) {
    if (policies.has(entry.workspace_id)) throw new Error("Each configured workspace needs a unique WAG issuer");
    const resources = Object.values(entry.resources);
    const scopes = [...new Set(resources.flat())].sort();
    if (!scopes.length || parseScopes(scopes.join(" ")) === null) throw new Error("Invalid WAG workload scope ceiling");
    let issuer: WagIssuer;
    try {
      const pem = await readText(entry.signing_key_file);
      const signer = localEs256Signer(entry.kid, createPrivateKey(pem));
      issuer = new WagIssuer(`${control.origin}/workload-issuers/${entry.workspace_id}`, signer, entry.previous_keys);
    } catch {
      throw new Error("WAG signing keys are unavailable or invalid");
    }
    const ownerLookup = entry.owner_lookup;
    if (ownerLookup) {
      const relaycastOrigins = new Set([new URL(config.relaygatePublicUrl).origin, new URL(config.relaycastPublicUrl).origin]);
      if (!relaycastOrigins.has(new URL(ownerLookup.resource).origin) ||
          !entry.resources[ownerLookup.resource]?.includes(WORKLOAD_MESSAGE_SEND_SCOPE)) {
        throw new Error("Workload owner lookup requires a registered RelayCast message-send resource");
      }
      const pair = { ...ownerLookup, issuer: issuer.issuer, workspaceId: entry.workspace_id };
      ownerLookupRegistrations.push(pair);
      if (ownerLookup.owner_link) ownerLinkRegistrations.push({ ...pair, owner_link: ownerLookup.owner_link });
    }
    policies.set(entry.workspace_id, { issuer, permissionTier: entry.permission_tier, scopes, resources: entry.resources });
  }

  const entries = [...policies];
  const issuers = entries.map(([, policy]) => policy.issuer);
  const verifier = new WagVerifier(audience, entries.map(([workspaceId, { issuer }]) => ({
    issuer: issuer.issuer, workspaceId, keys: issuer.jwks().keys,
  })));
  const identities = new Set<string>();
  for (const issuer of issuers) for (const key of issuer.jwks().keys) {
    const identity = `${key.x}.${key.y}`;
    if (identities.has(identity)) throw new Error("WAG signing keys must be unique to their issuer");
    identities.add(identity);
  }
  const store = new PostgresWagStore(db);
  const lookupCredentials = new Set(ownerLookupRegistrations.map(pair => pair.credential_sha256));
  if (ownerLinkRegistrations.some(pair => lookupCredentials.has(pair.owner_link.credential_sha256))) {
    throw new Error("Workload owner link and lookup credentials must be separate");
  }
  const resources = new Set(entries.flatMap(([, policy]) => Object.keys(policy.resources)));
  const scopedCredentials = Array.isArray(source) ? {} : source.introspection_credentials;
  const workloadIntrospectionCredentials = createWagIntrospectionCredentials(
    scopedCredentials, resources, config.introspectSecret,
  );
  const reserved = new Set([hashSecret(config.introspectSecret), ...Object.values(scopedCredentials).flat()]);
  if (ownerLookupRegistrations.some(pair => reserved.has(pair.credential_sha256))) {
    throw new Error("Workload owner lookup credentials must be separate from introspection credentials");
  }
  if (ownerLinkRegistrations.some(pair => reserved.has(pair.owner_link.credential_sha256))) {
    throw new Error("Workload owner link credentials must be separate from introspection credentials");
  }
  const ownerLinks = ownerLinkRegistrations.length ? createWagOwnerLinks(db, ownerLinkRegistrations) : undefined;
  const authority = new WagAuthority({
    verifier,
    store,
    resources,
    async allowedScopes(workload, resource) {
      const policy = policies.get(workload.identity.workspace_id);
      if (!policy || policy.issuer.issuer !== workload.issuer || policy.permissionTier !== workload.identity.permission_tier) return [];
      return policy.resources[resource] ?? [];
    },
  });

  return {
    workloadOAuth: createWagOAuth({ authorizationServer: audience, authority, issuers }),
    workloadOwnerLookup: ownerLookupRegistrations.length ? createWagOwnerLookup(ownerLookupRegistrations, authority) : undefined,
    workloadOwnerLinks: ownerLinks,
    workloadIntrospectionCredentials,
    workloadSpawnBroker: createWagSpawnBroker({
      authority, store, audience,
      async policyFor({ workspaceId, resource }) {
        const policy = policies.get(workspaceId);
        return policy?.resources[resource]?.length ? policy : null;
      },
    }),
    revokeWorkloadSpawn(input: WorkloadRevocation) {
      const policy = policies.get(input.workspaceId);
      return policy ? store.revokeSpawn({
        ...input, issuer: policy.issuer.issuer, permissionTier: policy.permissionTier, scopes: policy.scopes,
      }) : Promise.resolve(false);
    },
    async pruneExpired() {
      await Promise.all([store.pruneExpired(), ownerLinks?.pruneExpired()]);
    },
  };
}
