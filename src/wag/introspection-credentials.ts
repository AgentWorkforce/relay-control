import { hashSecret } from "../crypto.js";

export function createWagIntrospectionCredentials(
  entries: Readonly<Record<string, readonly string[]>>,
  resources: ReadonlySet<string>,
  legacySecret: string,
) {
  const audiences = new Map<string, string>();
  const resourceEntries = Object.entries(entries);
  const legacyDigest = hashSecret(legacySecret);
  for (const [audience, digests] of resourceEntries) {
    if (!resources.has(audience)) throw new Error("Workload introspection requires an exact registered resource");
    for (const digest of digests) {
      if (digest === legacyDigest || audiences.has(digest)) {
        throw new Error("Workload introspection credential digests must be separate and unique");
      }
      audiences.set(digest, audience);
    }
  }
  return {
    resourceCounts: resourceEntries.map(([audience, digests]) => ({ audience, count: digests.length })),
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
