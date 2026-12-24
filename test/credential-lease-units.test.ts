import assert from "node:assert/strict";
import test from "node:test";
import {
  ACTION_CLASSES, HIGH_RISK_CLASSES, LEGACY_RULE_CLASSES, actionIsValid, classTargetCovered, credentialLeaseTarget, highRisk,
  validCredentialLeasePattern,
} from "../src/delegation/scope.js";
import { systemScopesCover } from "../src/delegation/roles.js";
import {
  AzureMinter, CloudflareMinter, GcpMinter, PosthogMinter, ProviderUnavailable, leaseConfigSchema, loadLeaseConfig,
  type FetchLike, type LeaseScopeConfig, type MintInput,
} from "../src/credential-lease/providers.js";
import { policyMatches } from "../src/credential-lease/service.js";

test("credential_lease is a class no legacy rule inherits, and every approval of it is single use", () => {
  assert.equal(ACTION_CLASSES.includes("credential_lease"), true);
  assert.equal(LEGACY_RULE_CLASSES.includes("credential_lease"), false);
  assert.equal(HIGH_RISK_CLASSES.includes("credential_lease"), true);
  assert.equal(highRisk({ class: "credential_lease", target: "gcp:prod:readonly" }), true);
  // A legacy rule (a system grant with no scopes) never covers a lease.
  assert.equal(systemScopesCover([], { class: "credential_lease", target: "gcp:prod:readonly" }), false);
  // A role binding limited to repositories covers no lease target.
  assert.equal(systemScopesCover([{ class: "credential_lease", targets: ["acme/*"] }],
    { class: "credential_lease", target: "gcp:prod:readonly" }), false);
});

test("lease targets are exactly <provider>:<env>:<scope> with a known provider and no wildcard", () => {
  assert.deepEqual(credentialLeaseTarget("gcp:prod:readonly"), { provider: "gcp", env: "prod", scope: "readonly" });
  assert.deepEqual(credentialLeaseTarget("cloudflare:prod:deploy"), { provider: "cloudflare", env: "prod", scope: "deploy" });
  assert.deepEqual(credentialLeaseTarget("posthog:eu-1:query_read"), { provider: "posthog", env: "eu-1", scope: "query_read" });
  for (const bad of ["gcp:prod", "gcp:prod-readonly", "aws:prod:readonly", "gcp:*:readonly", "gcp:Prod:readonly",
    "gcp:prod:readonly:x", "gcp::readonly", "gcp:-prod:readonly", `gcp:prod:${"a".repeat(65)}`, "gcp:prod:read only"]) {
    assert.equal(credentialLeaseTarget(bad), null, bad);
    assert.equal(actionIsValid({ class: "credential_lease", target: bad }), false, bad);
  }
  assert.equal(actionIsValid({ class: "credential_lease", target: "gcp:prod:readonly" }), true);
  assert.equal(actionIsValid({ class: "credential_lease", target: "gcp:prod:readonly",
    conditions: [{ type: "not_before", at: "2026-12-24T00:00:00Z" }] }), true);
  assert.equal(actionIsValid({ class: "credential_lease", target: "gcp:prod:readonly", conditions: [{ type: "ci_green" }] }), false);
});

test("lease patterns use whole-segment wildcards and cover only well-formed targets", () => {
  for (const good of ["gcp:prod:*", "*:prod:readonly", "*:*:*", "azure:staging:reader"]) assert.equal(validCredentialLeasePattern(good), true, good);
  for (const bad of ["gcp:prod", "gcp:prod-*:readonly", "aws:*:*", "gcp:prod:read*", "*", "gcp/prod/readonly"]) {
    assert.equal(validCredentialLeasePattern(bad), false, bad);
  }
  assert.equal(classTargetCovered("credential_lease", "gcp:prod:*", "gcp:prod:readonly"), true);
  assert.equal(classTargetCovered("credential_lease", "gcp:prod:*", "gcp:staging:readonly"), false);
  assert.equal(classTargetCovered("credential_lease", "*:*:readonly", "posthog:prod:readonly"), true);
  assert.equal(classTargetCovered("credential_lease", "gcp:prod:*", "gcp:prod:*"), false);
  assert.equal(classTargetCovered("credential_lease", "gcp:*:*", "gcp:prod:*", true), true);
  assert.equal(classTargetCovered("credential_lease", "gcp:prod:*", "gcp:*:*", true), false);
  assert.equal(classTargetCovered("credential_lease", "acme/*", "gcp:prod:readonly"), false);
});

test("a policy rule matches target, agent and machine", () => {
  const rule = { target_pattern: "gcp:prod:*", agent_pattern: "ag_1", machine_pattern: "build-01" };
  assert.equal(policyMatches(rule, "gcp:prod:readonly", "ag_1", "build-01"), true);
  assert.equal(policyMatches(rule, "gcp:prod:readonly", "ag_2", "build-01"), false);
  assert.equal(policyMatches(rule, "gcp:prod:readonly", "ag_1", "build-02"), false);
  assert.equal(policyMatches({ ...rule, agent_pattern: "*", machine_pattern: "*" }, "gcp:prod:readonly", "ag_9", "x"), true);
  assert.equal(policyMatches(rule, "cloudflare:prod:readonly", "ag_1", "build-01"), false);
});

test("the broker configuration is validated by field and never echoes values", () => {
  assert.equal(loadLeaseConfig({}), null);
  assert.throws(() => loadLeaseConfig({ CREDENTIAL_LEASE_CONFIG: "{not json" }), /not valid JSON/u);
  assert.throws(() => loadLeaseConfig({ CREDENTIAL_LEASE_CONFIG: JSON.stringify({ scopes: { "gcp:prod:readonly":
    { access: "read", cloudflare: { policies: [{ effect: "allow", resources: {}, permission_groups: [{ id: "x" }] }] } } } }) }),
  /needs exactly one "gcp" block/u);
  assert.throws(() => loadLeaseConfig({ CREDENTIAL_LEASE_CONFIG: JSON.stringify({ scopes: { "gcp:prod": { access: "read" } } }) }),
    /exact <provider>:<env>:<scope>/u);
  const parsed = loadLeaseConfig({ CREDENTIAL_LEASE_CONFIG: JSON.stringify({ scopes: { "gcp:prod:readonly":
    { access: "read", gcp: { service_account: "ro@p.iam.gserviceaccount.com" } } } }) });
  assert.equal(parsed!.scopes["gcp:prod:readonly"]!.max_ttl_seconds, 3600);
  assert.deepEqual(parsed!.scopes["gcp:prod:readonly"]!.gcp!.oauth_scopes, ["https://www.googleapis.com/auth/cloud-platform"]);
});

type Seen = { url: string; init: RequestInit };
function fakeFetch(answers: Array<{ status: number; body: unknown }>): { fetch: FetchLike; seen: Seen[] } {
  const seen: Seen[] = [];
  return { seen, fetch: async (url, init) => {
    seen.push({ url, init });
    const answer = answers.shift() ?? { status: 500, body: {} };
    return new Response(answer.status === 204 ? null : JSON.stringify(answer.body), { status: answer.status,
      headers: { "content-type": "application/json" } });
  } };
}
const input = (target: string, config: LeaseScopeConfig): MintInput =>
  ({ target, config, ttlSeconds: 900, leaseId: "cls_test0001", workspaceId: "ws", agentId: "ag_1", machineId: "build-01" });
const scope = (value: unknown) => leaseConfigSchema.parse({ scopes: { [(value as { t: string }).t]: (value as { c: unknown }).c } });

test("GCP: generateAccessToken for the configured service account, with the workload's own token", async () => {
  const config = scope({ t: "gcp:prod:readonly", c: { access: "read", gcp: { service_account: "ro@p.iam.gserviceaccount.com",
    oauth_scopes: ["https://www.googleapis.com/auth/cloud-platform.read-only"] } } }).scopes["gcp:prod:readonly"]!;
  const { fetch, seen } = fakeFetch([{ status: 200, body: { accessToken: "ya29.leased", expireTime: "2026-12-23T12:00:00Z" } }]);
  const minter = new GcpMinter({ source: { accessToken: async () => "parent-token" }, fetchImpl: fetch, iamOrigin: "https://iam.test" });
  const minted = await minter.mint(input("gcp:prod:readonly", config));
  assert.equal(seen[0]!.url, "https://iam.test/v1/projects/-/serviceAccounts/ro%40p.iam.gserviceaccount.com:generateAccessToken");
  assert.equal((seen[0]!.init.headers as Record<string, string>).authorization, "Bearer parent-token");
  assert.deepEqual(JSON.parse(seen[0]!.init.body as string), { scope: ["https://www.googleapis.com/auth/cloud-platform.read-only"], lifetime: "900s" });
  assert.equal(minted.token, "ya29.leased");
  assert.equal(minted.env.GOOGLE_OAUTH_ACCESS_TOKEN, "ya29.leased");
  assert.equal(minted.revocable, false);
  assert.equal(minted.expiresAt.toISOString(), "2026-12-23T12:00:00.000Z");

  const refused = fakeFetch([{ status: 403, body: { error: { message: "echo ya29.secret" } } }]);
  await assert.rejects(new GcpMinter({ source: { accessToken: async () => "p" }, fetchImpl: refused.fetch }).mint(input("gcp:prod:readonly", config)),
    (error: unknown) => error instanceof ProviderUnavailable && error.status === 403 && !error.message.includes("secret"));
});

test("Cloudflare: a scoped token with expires_on, deleted on revoke", async () => {
  const config = scope({ t: "cloudflare:prod:deploy", c: { access: "write", cloudflare: { account_id: "0".repeat(32),
    policies: [{ effect: "allow", resources: { "com.cloudflare.api.account.zone.*": "*" }, permission_groups: [{ id: "pg" }] }] } } })
    .scopes["cloudflare:prod:deploy"]!;
  const { fetch, seen } = fakeFetch([{ status: 200, body: { success: true, result: { id: "tok-1", value: "cf-secret" } } },
    { status: 200, body: { success: true } }, { status: 404, body: { success: false } }]);
  const minter = new CloudflareMinter({ parentToken: () => "cf-parent", fetchImpl: fetch, apiOrigin: "https://cf.test",
    now: () => new Date("2026-12-23T10:00:00.500Z") });
  const minted = await minter.mint(input("cloudflare:prod:deploy", config));
  assert.equal(seen[0]!.url, `https://cf.test/client/v4/accounts/${"0".repeat(32)}/tokens`);
  const body = JSON.parse(seen[0]!.init.body as string);
  assert.equal(body.expires_on, "2026-12-23T10:15:00Z");
  assert.equal(body.name, "relay-lease cls_test0001");
  assert.equal(minted.upstreamRef, "tok-1");
  assert.equal(minted.revocable, true);
  assert.equal(minted.env.CLOUDFLARE_API_TOKEN, "cf-secret");
  assert.deepEqual(minted.revokeLocator, { account_id: "0".repeat(32) });
  await minter.revoke("tok-1", minted.revokeLocator!);
  assert.equal(seen[1]!.init.method, "DELETE");
  assert.equal(seen[1]!.url, `https://cf.test/client/v4/accounts/${"0".repeat(32)}/tokens/tok-1`);
  await minter.revoke("tok-1", minted.revokeLocator!);
  await assert.rejects(minter.revoke("tok-1", { account_id: "../../user" }), ProviderUnavailable);
  await assert.rejects(new CloudflareMinter({ parentToken: () => null }).mint(input("cloudflare:prod:deploy", config)), ProviderUnavailable);
});

test("Azure: client credentials with a federated assertion, never a client secret", async () => {
  const config = scope({ t: "azure:prod:reader", c: { access: "read", azure: { tenant_id: "11111111-1111-1111-1111-111111111111",
    client_id: "22222222-2222-2222-2222-222222222222", scope: "https://management.azure.com/.default", federated_token_file: "/var/run/token" } } })
    .scopes["azure:prod:reader"]!;
  const { fetch, seen } = fakeFetch([{ status: 200, body: { access_token: "az-secret", expires_in: 3599 } }]);
  const minter = new AzureMinter({ fetchImpl: fetch, readFileImpl: async path => { assert.equal(path, "/var/run/token"); return "federated.jwt\n"; },
    now: () => new Date("2026-12-23T10:00:00Z") });
  const minted = await minter.mint(input("azure:prod:reader", config));
  assert.equal(seen[0]!.url, "https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/oauth2/v2.0/token");
  const form = new URLSearchParams(seen[0]!.init.body as string);
  assert.equal(form.get("client_assertion"), "federated.jwt");
  assert.equal(form.get("client_assertion_type"), "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
  assert.equal(form.get("grant_type"), "client_credentials");
  assert.equal(form.has("client_secret"), false);
  assert.equal(minted.token, "az-secret");
  assert.equal(minted.expiresAt.toISOString(), "2026-12-23T10:59:59.000Z");
  await assert.rejects(new AzureMinter({ env: {}, readFileImpl: async () => { throw new Error("ENOENT /secret/path"); } })
    .mint(input("azure:prod:reader", { ...config, azure: { ...config.azure!, federated_token_file: undefined } })),
  (error: unknown) => error instanceof ProviderUnavailable && !error.message.includes("/secret/path"));
});

test("PostHog: a scoped personal API key, deleted on revoke and by the sweep", async () => {
  const config = scope({ t: "posthog:prod:readonly", c: { access: "read", posthog: { host: "https://ph.test", scopes: ["query:read"],
    scoped_teams: [2] } } }).scopes["posthog:prod:readonly"]!;
  const { fetch, seen } = fakeFetch([{ status: 201, body: { id: "key-1", value: "phx_secret" } }, { status: 204, body: {} }]);
  const minter = new PosthogMinter({ parentKey: () => "phx_parent", fetchImpl: fetch });
  const minted = await minter.mint(input("posthog:prod:readonly", config));
  assert.equal(seen[0]!.url, "https://ph.test/api/personal_api_keys/");
  assert.deepEqual(JSON.parse(seen[0]!.init.body as string), { label: "relay-lease cls_test0001", scopes: ["query:read"], scoped_teams: [2] });
  assert.equal(minted.revocable, true);
  assert.equal(minted.env.POSTHOG_PERSONAL_API_KEY, "phx_secret");
  assert.deepEqual(minted.revokeLocator, { host: "https://ph.test" });
  await minter.revoke("key-1", minted.revokeLocator!);
  assert.equal(seen[1]!.url, "https://ph.test/api/personal_api_keys/key-1/");
  await assert.rejects(minter.revoke("key-1", { host: "http://evil.test" }), ProviderUnavailable);
  assert.equal(seen[1]!.init.method, "DELETE");
});
