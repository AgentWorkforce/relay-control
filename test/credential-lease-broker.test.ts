import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test, { type TestContext } from "node:test";
import { encryptSecret } from "../src/crypto.js";
import { leaseConfigSchema, type LeaseConfig, type MintInput, type MintedCredential, type ProviderMinter } from "../src/credential-lease/providers.js";
import { sweepLeases } from "../src/credential-lease/service.js";
import { copilotDesktopSetup } from "./support/copilot-desktop.js";
import { request } from "./support/harness.js";

// The credential lease broker (relay-control#676): relay-node's client
// (relay#2536) calls POST .../messaging/credential-leases with the owner's
// Desktop bearer and {agent_id, agent_token}; a policy rule pre-approves read
// scopes, anything else needs the owner's one-tap Tier O approval.

const KEYRING = { active: { id: "test-key", key: Buffer.alloc(32, 7) } };
const SECRET_PREFIX = "leased-secret-";

const CONFIG: LeaseConfig = leaseConfigSchema.parse({
  scopes: {
    "gcp:prod:readonly": { access: "read", max_ttl_seconds: 1800, gcp: { service_account: "ro@acme-prod.iam.gserviceaccount.com" } },
    "gcp:prod:other-org": { access: "read", workspaces: ["00000000-0000-4000-8000-000000000000"],
      gcp: { service_account: "ro@acme-prod.iam.gserviceaccount.com" } },
    "cloudflare:prod:deploy": { access: "write", max_ttl_seconds: 900,
      cloudflare: { policies: [{ effect: "allow", resources: { "com.cloudflare.api.account.*": "*" }, permission_groups: [{ id: "pg1" }] }] } },
  },
});

class FakeMinter implements ProviderMinter {
  readonly mints: MintInput[] = [];
  readonly revoked: string[] = [];
  revoke?: (ref: string) => Promise<void>;
  constructor(readonly provider: "gcp" | "cloudflare", revocable: boolean) {
    if (revocable) this.revoke = async ref => { this.revoked.push(ref); };
  }
  async mint(input: MintInput): Promise<MintedCredential> {
    this.mints.push(input);
    const token = `${SECRET_PREFIX}${input.leaseId}`;
    return { kind: this.provider === "gcp" ? "oauth_access_token" : "api_token", token,
      expiresAt: new Date(Date.now() + input.ttlSeconds * 1000), env: { TOKEN: token },
      upstreamRef: this.revoke ? `upstream-${this.mints.length}` : "ro@acme-prod.iam.gserviceaccount.com", revocable: Boolean(this.revoke) };
  }
}

async function setup(t: TestContext, options: { leases?: boolean; approvalsPage?: boolean } = {}) {
  const clock = { offsetMs: 0 };
  const gcp = new FakeMinter("gcp", false);
  const cloudflare = new FakeMinter("cloudflare", true);
  const credentialLeases = options.leases === false ? null : { config: CONFIG, minters: { gcp, cloudflare } };
  const env = await copilotDesktopSetup(t, { credentialLeases, now: () => new Date(Date.now() + clock.offsetMs) }, undefined,
    { approvalsPageEnabled: options.approvalsPage ?? true });
  const desktop = await env.desktopSignIn({ hostName: "build-01" });
  const base = `/api/v1/workspaces/${env.workspaceId}`;
  const browser = (path: string, method: string, body?: unknown) =>
    request(env.origin, `/cloud${base}${path}`, { method, cookie: desktop.session, ...(method === "GET" ? {} : { body: body ?? {} }),
      headers: { origin: env.origin } });
  async function desktopIdentity(name: string, userId = env.ownerId) {
    const agent = env.world.addAgent(name);
    await env.database.query(
      `INSERT INTO desktop_relay_identities
         (id, workspace_id, organization_id, user_id, relaycast_workspace_id, source_id, agent_name,
          agent_remote_id, address, token_ciphertext)
       VALUES ($1, $2, $3, $4, 'rw_primary', $5, $6, $7, $8, $9)`,
      [randomUUID(), env.workspaceId, env.orgId, userId, randomUUID(), name, agent.id,
        `${name}@cloud-${agent.id}`, encryptSecret(agent.token, KEYRING.active)],
    );
    return agent;
  }
  const lease = (op: "" | "/list" | "/revoke", body: unknown, token: string | undefined = desktop.accessToken) =>
    request(env.origin, `/cloud${base}/messaging/credential-leases${op}`, { method: "POST", ...(token ? { token } : {}), body });
  return { ...env, clock, gcp, cloudflare, desktop, base, browser, desktopIdentity, lease };
}

async function enableDelegation(f: Awaited<ReturnType<typeof setup>>) {
  const enabled = await f.browser("/delegates/policy", "PUT", { delegation_enabled: true });
  assert.equal(enabled.status, 200, enabled.raw);
}

/** No leased secret is ever stored: every column of every lease and audit row is free of it. */
async function assertNoSecretsStored(f: Awaited<ReturnType<typeof setup>>) {
  const dump = JSON.stringify([
    (await f.database.query("SELECT * FROM credential_leases")).rows,
    (await f.database.query("SELECT * FROM credential_lease_policies")).rows,
    (await f.database.query("SELECT * FROM delegation_audit_events")).rows,
    (await f.database.query("SELECT * FROM delegation_approval_requests")).rows,
    (await f.database.query("SELECT * FROM credential_lease_requests")).rows,
    (await f.database.query("SELECT * FROM credential_lease_revocations")).rows,
  ]);
  assert.equal(dump.includes(SECRET_PREFIX), false, "a leased secret reached the database");
}

test("credential leases are 404 not_enabled when the broker is not configured", async t => {
  const f = await setup(t, { leases: false });
  const agent = await f.desktopIdentity("worker");
  const refused = await f.lease("", { agent_id: agent.id, agent_token: agent.token, target: "gcp:prod:readonly" });
  assert.equal(refused.status, 404, refused.raw);
  assert.equal(refused.body.error.code, "not_enabled");
  assert.equal((await f.browser("/delegates/credential-lease-policies", "GET")).status, 404);
});

test("a policy rule pre-approves a read scope: issued, clamped, recorded without the secret, listed and revoked", async t => {
  const f = await setup(t);
  const agent = await f.desktopIdentity("worker");
  const creds = { agent_id: agent.id, agent_token: agent.token };

  // Delegation off: no leases at all.
  assert.equal((await f.browser("/delegates/policy", "PUT", { delegation_enabled: false })).status, 200);
  const off = await f.lease("", { ...creds, target: "gcp:prod:readonly" });
  assert.equal(off.status, 403, off.raw);
  assert.equal(off.body.error.code, "not_enabled");
  await enableDelegation(f);
  // A policy that allows other classes only also turns leases off.
  assert.equal((await f.browser("/delegates/policy", "PUT", { delegation_enabled: true, allowed_classes: ["merge"] })).status, 200);
  assert.equal((await f.lease("", { ...creds, target: "gcp:prod:readonly" })).body.error.code, "not_enabled");
  assert.equal((await f.browser("/delegates/policy", "PUT", { delegation_enabled: true, allowed_classes: null })).status, 200);

  const badPattern = await f.browser("/delegates/credential-lease-policies", "POST", { target_pattern: "gcp:prod-*:readonly" });
  assert.equal(badPattern.status, 400, badPattern.raw);
  // A machine name is self-declared at Desktop sign-in: a rule never pre-approves on it alone.
  const machineOnly = await f.browser("/delegates/credential-lease-policies", "POST", { target_pattern: "gcp:prod:*", machine: "build-01" });
  assert.equal(machineOnly.status, 400, machineOnly.raw);
  const rule = await f.browser("/delegates/credential-lease-policies", "POST",
    { target_pattern: "gcp:prod:*", agent: agent.id, machine: "build-01", max_ttl_seconds: 600, note: "prod reads" });
  assert.equal(rule.status, 201, rule.raw);
  assert.match(rule.body.policy_id, /^clp_/u);

  const issued = await f.lease("", { ...creds, target: "gcp:prod:readonly", ttl_seconds: 3600, machine_id: "build-01" });
  assert.equal(issued.status, 200, issued.raw);
  assert.equal(issued.headers.get("cache-control")?.includes("no-store"), true);
  const { lease, credential } = issued.body.data;
  assert.equal(issued.body.data.status, "issued");
  assert.match(lease.lease_id, /^cls_/u);
  assert.equal(lease.target, "gcp:prod:readonly");
  assert.equal(lease.decision, "policy");
  assert.equal(lease.policy_id, rule.body.policy_id);
  assert.equal(lease.approval_id, null);
  assert.equal(lease.machine_id, "build-01");
  assert.equal(lease.agent_id, agent.id);
  // min(requested 3600, rule 600, scope 1800)
  assert.equal(lease.ttl_seconds, 600);
  assert.equal(f.gcp.mints[0]!.ttlSeconds, 600);
  assert.equal(credential.kind, "oauth_access_token");
  assert.equal(credential.token, `${SECRET_PREFIX}${lease.lease_id}`);
  assert.deepEqual(credential.env, { TOKEN: credential.token });
  assert.equal("upstream_ref" in lease, false);
  await assertNoSecretsStored(f);
  const audit = (await f.database.query<{ event: string; data: Record<string, unknown> }>(
    "SELECT event, data FROM delegation_audit_events WHERE event LIKE 'credential_lease%' ORDER BY id")).rows;
  assert.deepEqual(audit.map(row => row.event), ["credential_lease_policy.created", "credential_lease.issued"]);

  const listed = await f.lease("/list", creds);
  assert.equal(listed.status, 200, listed.raw);
  assert.deepEqual(listed.body.data.leases.map((row: { lease_id: string }) => row.lease_id), [lease.lease_id]);
  const ownerView = await f.browser("/delegates/credential-leases", "GET");
  assert.equal(ownerView.status, 200, ownerView.raw);
  assert.equal(ownerView.body.leases.length, 1);

  const revoked = await f.lease("/revoke", { ...creds, lease_id: lease.lease_id });
  assert.equal(revoked.status, 200, revoked.raw);
  assert.equal(revoked.body.data.lease.revoke_reason, "agent");
  assert.equal((await f.lease("/revoke", { ...creds, lease_id: lease.lease_id })).status, 200);
  assert.deepEqual((await f.lease("/list", creds)).body.data.leases, []);
  assert.equal((await f.lease("/list", { ...creds, include_inactive: true })).body.data.leases.length, 1);

  // A workspace that requires an owner approval for every lease: no rule pre-approves one.
  assert.equal((await f.browser("/delegates/policy", "PUT", { delegation_enabled: true, require_tier_o: ["credential_lease"] })).status, 200);
  const tierO = await f.lease("", { ...creds, target: "gcp:prod:readonly", idempotency_key: "tier-o-only-1" });
  assert.equal(tierO.status, 202, tierO.raw);
  assert.equal((await f.browser("/delegates/policy", "PUT", { delegation_enabled: true, require_tier_o: [] })).status, 200);

  // Another machine is not covered by the rule: it falls through to an owner approval.
  const otherMachine = await f.lease("", { ...creds, target: "gcp:prod:readonly", machine_id: "elsewhere" });
  assert.equal(otherMachine.status, 403, otherMachine.raw);
  assert.equal(otherMachine.body.error.code, "machine_mismatch");

  // A revoked rule pre-approves nothing.
  assert.equal((await f.browser(`/delegates/credential-lease-policies/${rule.body.policy_id}`, "DELETE")).status, 200);
  const afterRevoke = await f.lease("", { ...creds, target: "gcp:prod:readonly", idempotency_key: "after-revoke-1" });
  assert.equal(afterRevoke.status, 202, afterRevoke.raw);
  assert.equal(afterRevoke.body.data.status, "approval_required");
});

test("a write scope always needs the owner's Tier O approval, redeemed once; the agent's revoke reaches the provider", async t => {
  const f = await setup(t);
  await enableDelegation(f);
  const agent = await f.desktopIdentity("deployer");
  const creds = { agent_id: agent.id, agent_token: agent.token };
  // Even a rule that names everything never pre-approves a write scope.
  assert.equal((await f.browser("/delegates/credential-lease-policies", "POST", { target_pattern: "*:*:*" })).status, 201);

  const asked = await f.lease("", { ...creds, target: "cloudflare:prod:deploy", ttl_seconds: 3600, reason: "ship #42",
    idempotency_key: "deploy-42" });
  assert.equal(asked.status, 202, asked.raw);
  const pending = asked.body.data;
  assert.equal(pending.status, "approval_required");
  assert.match(pending.request_id, /^apq_/u);
  assert.match(pending.approve_url, /\/dashboard\/approvals\/apq_/u);
  assert.equal(f.cloudflare.mints.length, 0);
  // The same key returns the same request.
  assert.equal((await f.lease("", { ...creds, target: "cloudflare:prod:deploy", ttl_seconds: 3600, reason: "ship #42",
    idempotency_key: "deploy-42" })).body.data.request_id, pending.request_id);
  const stillPending = await f.lease("", { ...creds, target: "cloudflare:prod:deploy", approval_ref: pending.request_id });
  assert.equal(stillPending.status, 202, stillPending.raw);

  const request = (await f.database.query<{ actions: unknown; note: string }>(
    "SELECT actions, note FROM delegation_approval_requests WHERE id = $1", [pending.request_id])).rows[0]!;
  assert.deepEqual(request.actions, [{ class: "credential_lease", target: "cloudflare:prod:deploy" }]);
  assert.match(request.note, /900s on build-01: ship #42/u);

  const approved = await f.browser(`/delegates/approval-requests/${pending.request_id}`, "POST", { decision: "approve" });
  assert.equal(approved.status, 200, approved.raw);

  // Another agent of the same owner cannot use this request.
  const other = await f.desktopIdentity("other-worker");
  const foreign = await f.lease("", { agent_id: other.id, agent_token: other.token, target: "cloudflare:prod:deploy",
    approval_ref: pending.request_id });
  assert.equal(foreign.status, 404, foreign.raw);

  const issued = await f.lease("", { ...creds, target: "cloudflare:prod:deploy", ttl_seconds: 3600, approval_ref: pending.request_id });
  assert.equal(issued.status, 200, issued.raw);
  const { lease, credential } = issued.body.data;
  assert.equal(lease.decision, "owner_approval");
  assert.equal(lease.policy_id, null);
  assert.match(lease.approval_id, /^apv_/u);
  assert.equal(lease.ttl_seconds, 900);
  assert.equal(credential.kind, "api_token");

  // Single use: the approval mints exactly one lease.
  const replay = await f.lease("", { ...creds, target: "cloudflare:prod:deploy", approval_ref: lease.approval_id });
  assert.equal(replay.status, 403, replay.raw);
  assert.equal(replay.body.error.code, "consumed");
  // An approval for one target covers no other.
  const wrongTarget = await f.lease("", { ...creds, target: "gcp:prod:readonly", approval_ref: lease.approval_id });
  assert.equal(wrongTarget.status, 403, wrongTarget.raw);
  assert.equal(f.cloudflare.mints.length, 1);

  const revoked = await f.lease("/revoke", { ...creds, lease_id: lease.lease_id });
  assert.equal(revoked.status, 200, revoked.raw);
  assert.deepEqual(f.cloudflare.revoked, ["upstream-1"]);
  const queued = (await f.database.query<{ revoked_at: Date | null; locator: unknown }>(
    "SELECT revoked_at, locator FROM credential_lease_revocations WHERE lease_id = $1", [lease.lease_id])).rows[0]!;
  assert.notEqual(queued.revoked_at, null);
  await assertNoSecretsStored(f);
});

test("an owner approval binds the lifetime and machine the owner saw, and only a broker-opened request counts", async t => {
  const f = await setup(t);
  await enableDelegation(f);
  const agent = await f.desktopIdentity("deployer");
  const creds = { agent_id: agent.id, agent_token: agent.token };
  const asked = await f.lease("", { ...creds, target: "cloudflare:prod:deploy", ttl_seconds: 120, idempotency_key: "short-ttl-1" });
  assert.equal(asked.status, 202, asked.raw);
  assert.equal((await f.browser(`/delegates/approval-requests/${asked.body.data.request_id}`, "POST", { decision: "approve" })).status, 200);
  // The same owner's other Desktop (another machine) cannot redeem it.
  const laptop = await f.desktopSignIn({ hostName: "laptop" });
  const elsewhere = await f.lease("", { ...creds, target: "cloudflare:prod:deploy", approval_ref: asked.body.data.request_id }, laptop.accessToken);
  assert.equal(elsewhere.status, 403, elsewhere.raw);
  assert.equal(elsewhere.body.error.code, "machine_mismatch");
  // Asking for longer than the owner saw gets what the owner saw.
  const issued = await f.lease("", { ...creds, target: "cloudflare:prod:deploy", ttl_seconds: 3600, approval_ref: asked.body.data.request_id });
  assert.equal(issued.status, 200, issued.raw);
  assert.equal(issued.body.data.lease.ttl_seconds, 120);
  assert.equal(f.cloudflare.mints[0]!.ttlSeconds, 120);
  // An approval id no lease request of this agent names issues nothing.
  const stray = await f.lease("", { ...creds, target: "cloudflare:prod:deploy", approval_ref: "apv_notALeaseRequest01" });
  assert.equal(stray.status, 404, stray.raw);
  assert.equal(stray.body.error.code, "not_found");
});

test("an agent whose own grant leaves out credential_lease is refused before its owner is asked", async t => {
  const f = await setup(t);
  await enableDelegation(f);
  const agent = await f.desktopIdentity("merger");
  const granted = await f.browser("/delegates", "POST", { delegate_agent_id: agent.id, scopes: [{ class: "merge", targets: ["acme/*"] }] });
  assert.equal(granted.status, 201, granted.raw);
  const refused = await f.lease("", { agent_id: agent.id, agent_token: agent.token, target: "cloudflare:prod:deploy" });
  assert.equal(refused.status, 403, refused.raw);
  assert.equal(refused.body.error.code, "out_of_scope");
  assert.equal((await f.database.query("SELECT 1 FROM delegation_approval_requests")).rows.length, 0);
});

test("without an approvals page no owner request is opened; a target limited to other workspaces is unknown here", async t => {
  const f = await setup(t, { approvalsPage: false });
  await enableDelegation(f);
  const agent = await f.desktopIdentity("deployer");
  const creds = { agent_id: agent.id, agent_token: agent.token };
  const refused = await f.lease("", { ...creds, target: "cloudflare:prod:deploy" });
  assert.equal(refused.status, 403, refused.raw);
  assert.equal(refused.body.error.code, "approvals_unavailable");
  assert.equal((await f.database.query("SELECT 1 FROM delegation_approval_requests")).rows.length, 0);
  const foreign = await f.lease("", { ...creds, target: "gcp:prod:other-org" });
  assert.equal(foreign.status, 404, foreign.raw);
  assert.equal(foreign.body.error.code, "unknown_scope");
});

test("a denied request refuses the lease; the expiry sweep revokes expired revocable credentials", async t => {
  const f = await setup(t);
  await enableDelegation(f);
  const agent = await f.desktopIdentity("deployer");
  const creds = { agent_id: agent.id, agent_token: agent.token };
  const asked = await f.lease("", { ...creds, target: "cloudflare:prod:deploy", idempotency_key: "deny-me-1" });
  assert.equal((await f.browser(`/delegates/approval-requests/${asked.body.data.request_id}`, "POST", { decision: "deny" })).status, 200);
  const denied = await f.lease("", { ...creds, target: "cloudflare:prod:deploy", approval_ref: asked.body.data.request_id });
  assert.equal(denied.status, 403, denied.raw);
  assert.equal(denied.body.error.code, "approval_denied");

  const second = await f.lease("", { ...creds, target: "cloudflare:prod:deploy", idempotency_key: "sweep-me-1" });
  assert.equal((await f.browser(`/delegates/approval-requests/${second.body.data.request_id}`, "POST", { decision: "approve" })).status, 200);
  const issued = await f.lease("", { ...creds, target: "cloudflare:prod:deploy", approval_ref: second.body.data.request_id });
  assert.equal(issued.status, 200, issued.raw);
  // The target leaving the configuration does not strand the credential: the queue holds what the revoke needs.
  const deps = { database: f.database, config: leaseConfigSchema.parse({ scopes: {} }), minters: { gcp: f.gcp, cloudflare: f.cloudflare } };
  assert.deepEqual(await sweepLeases(deps), { revoked: 0, failed: 0 });
  assert.deepEqual(await sweepLeases({ ...deps, now: () => new Date(Date.now() + 901_000) }), { revoked: 1, failed: 0 });
  assert.deepEqual(f.cloudflare.revoked, ["upstream-1"]);
  assert.deepEqual(await sweepLeases({ ...deps, now: () => new Date(Date.now() + 901_000) }), { revoked: 0, failed: 0 });
});

test("the broker refuses a foreign agent, a wrong token, a non-Desktop credential, an unknown target and a bad body", async t => {
  const f = await setup(t);
  await enableDelegation(f);
  const agent = await f.desktopIdentity("worker");
  const creds = { agent_id: agent.id, agent_token: agent.token };
  const bobId = await f.addMember("bob@example.com");
  const bobs = await f.desktopIdentity("bobs-worker", bobId);

  const foreign = await f.lease("", { agent_id: bobs.id, agent_token: bobs.token, target: "gcp:prod:readonly" });
  assert.equal(foreign.status, 403, foreign.raw);
  assert.equal(foreign.body.error.code, "invalid_agent");
  assert.equal((await f.lease("", { ...creds, agent_token: "at_wrong_token_value", target: "gcp:prod:readonly" })).status, 403);
  const anonymous = await f.lease("", { ...creds, target: "gcp:prod:readonly" }, "");
  assert.equal(anonymous.status, 401, anonymous.raw);
  assert.equal(anonymous.body.error.code, "unauthorized");
  assert.equal((await f.lease("", { ...creds, target: "gcp:prod:readonly" }, await f.deviceLogin())).status, 403);

  const unknown = await f.lease("", { ...creds, target: "gcp:staging:readonly" });
  assert.equal(unknown.status, 404, unknown.raw);
  assert.equal(unknown.body.error.code, "unknown_scope");
  for (const target of ["gcp:prod", "aws:prod:readonly", "gcp:prod:*", "GCP:prod:readonly", "gcp:prod:readonly:extra"]) {
    const bad = await f.lease("", { ...creds, target });
    assert.equal(bad.status, 400, `${target}: ${bad.raw}`);
  }
  assert.equal((await f.lease("", { ...creds, target: "gcp:prod:readonly", ttl_seconds: 10 })).status, 400);
  assert.equal((await f.lease("", { ...creds, target: "gcp:prod:readonly", owner_user_id: bobId })).status, 400);
  // Members cannot write rules.
  const bobDesktop = await f.desktopSignIn({ hostName: "bob-box", userId: bobId });
  const bobRule = await request(f.origin, `${f.base}/delegates/credential-lease-policies`, { method: "POST",
    token: bobDesktop.accessToken, body: { target_pattern: "gcp:prod:*" } });
  assert.equal(bobRule.status, 403, bobRule.raw);
  assert.equal(f.gcp.mints.length, 0);
});
