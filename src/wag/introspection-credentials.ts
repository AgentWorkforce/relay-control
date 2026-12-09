import { hashSecret } from "../crypto.js";

type CredentialDigests = readonly string[];
export type WorkloadIntrospectionEntries = Readonly<Record<string,
  CredentialDigests | Readonly<Record<string, CredentialDigests>>>>;

export function createWagIntrospectionCredentials(
  entries: WorkloadIntrospectionEntries,
  resources: ReadonlySet<string>,
  legacySecret: string,
) {
  const audiences = new Map<string, string>();
  const resourceCounts: { audience: string; count: number; verifier?: string }[] = [];
  const legacyDigest = hashSecret(legacySecret);
  for (const [audience, configured] of Object.entries(entries)) {
    if (!resources.has(audience)) throw new Error("Workload introspection requires an exact registered resource");
    const verifiers = Array.isArray(configured) ? [[undefined, configured] as const] : Object.entries(configured);
    for (const [verifier, digests] of verifiers) {
      for (const digest of digests) {
        if (digest === legacyDigest || audiences.has(digest)) {
          throw new Error("Workload introspection credential digests must be separate and unique");
        }
        audiences.set(digest, audience);
      }
      resourceCounts.push({ audience, count: digests.length, ...(verifier === undefined ? {} : { verifier }) });
    }
  }
  return {
    resourceCounts,
    audienceFor(credential: string) {
      if (!/^relay_wic_[A-Za-z0-9_-]{43}$/.test(credential)) return undefined;
      return audiences.get(hashSecret(credential));
    },
    requiredFor(audience: string) {
      return Object.hasOwn(entries, audience);
    },
  };
}

export type WagIntrospectionCredentials = ReturnType<typeof createWagIntrospectionCredentials>;
