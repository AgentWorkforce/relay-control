import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import test, { type TestContext } from "node:test";
import { createAdminModule } from "../src/admin/routes.js";
import { createApp } from "../src/app.js";
import { readCapturePolicy, uploadPolicyVerdict } from "../src/capture-policy.js";
import type { SelfhostConfig } from "../src/config.js";
import { NO_FEATURES } from "../src/features.js";
import { migrate } from "../src/migrations.js";
import { ControlPlaneStore } from "../src/store.js";
import type { TenancyMode } from "../src/tenancy.js";
import { close, listen, PGliteDatabase, request } from "./support/harness.js";

/**
 * periodic_publish_seconds (docs/workspace-policy.md, "v2-only capture keys"):
 * validation, operator-organization-only writes, storage outside the v1
 * capture policy, and serving disabled for every workspace until a trusted
 * per-workspace binding exists.
 */

const BOOTSTRAP = "bootstrap-token-that-is-at-least-32-bytes";
const KEYRING = { active: { id: "test-key", key: Buffer.alloc(32, 7) } };
const HISTORY = "https://history.selfhosted.test";
const EXCHANGE = "/api/v1/auth/enrollment/token";
const KEY = "periodic_publish_seconds";
const RANGE = /periodic_publish_seconds must be an integer from 1 to 3600/;

async function setup(t: TestContext, tenancy: TenancyMode) {
  const database = new PGliteDatabase();
  await migrate(database);
  const control = createServer();
  const origin = await listen(control);
  const config: SelfhostConfig = {
    databaseUrl: "unused",
    publicBaseUrl: origin,
    relaycastUrl: "http://relaycast.invalid",
    relaycastPublicUrl: "https://relaycast.selfhosted.test",
    relayhistoryUrl: "http://relayhistory.invalid",
    relayhistoryPublicUrl: HISTORY,
    sessionReadApi: { url: "http://relayhistory.invalid", publicUrl: HISTORY, secret: "r".repeat(32) },
    bootstrapToken: BOOTSTRAP,
    encryptionKeyring: KEYRING,
    internalServiceToken: null,
    oauthRedirectUrl: `${origin}/api/v1/integrations/oauth/callback`,
    dashboardUrl: `${origin}/dashboard/`,
    port: 0,
    host: "127.0.0.1",
  };
  const store = new ControlPlaneStore(database, KEYRING, 0, { tenancy });
  const admin = createAdminModule({ config, database, keyring: KEYRING });
  control.on("request", createApp({ config, store, admin, features: NO_FEATURES }));
  t.after(async () => {
    await close(control);
    await database.close();
  });

  const deviceToken = async (userId: string, workspaceId: string) => {
    const started = await request(origin, "/api/v1/auth/device/start", { method: "POST", body: {} });
    const approved = await request(origin, "/api/v1/auth/device/approve", {
      method: "POST",
      token: BOOTSTRAP,
      body: { action: "approve", user_code: started.body.user_code, user_id: userId, workspace_id: workspaceId },
    });
    assert.equal(approved.status, 200, approved.raw);
    const issued = await request(origin, "/api/v1/auth/device/token", {
      method: "POST",
      body: { device_code: started.body.device_code },
    });
    assert.equal(issued.status, 200, issued.raw);
    return issued.body.access_token as string;
  };

  /** An organization with a `fleet` and a `sibling` workspace and an owner token on `fleet`. */
  const organization = async (name: string) => {
    const slug = name.toLowerCase();
    const org = await request(origin, "/api/v1/organizations", {
      method: "POST",
      token: BOOTSTRAP,
      body: { name, ownerEmail: `owner@${slug}.test`, ownerName: "Owner" },
    });
    assert.equal(org.status, 201, org.raw);
    const organizationId = org.body.id as string;
    const workspace = async (workspaceName: string) => {
      const created = await request(origin, `/api/v1/organizations/${organizationId}/workspaces`, {
        method: "POST",
        token: BOOTSTRAP,
        body: { name: `${slug}-${workspaceName}`, relaycastApiKey: `rk_${slug}_${workspaceName}` },
      });
      assert.equal(created.status, 201, created.raw);
      return created.body.id as string;
    };
    const fleet = await workspace("fleet");
    const sibling = await workspace("sibling");
    const ownerId = org.body.owner.id as string;
    const owner = await deviceToken(ownerId, fleet);
    const ownerOnSibling = await deviceToken(ownerId, sibling);
    const policyPath = `/api/v1/organizations/${organizationId}/workspace-policy`;
    const put = (body: Record<string, unknown>) =>
      request(origin, policyPath, { method: "PUT", token: BOOTSTRAP, body });
    const get = () => request(origin, policyPath, { token: BOOTSTRAP });
    const accessMe = (token: string, workspaceId = fleet) =>
      request(origin, `/api/v1/workspaces/${workspaceId}/access/me`, { token });
    /** A managed session: an enrollment key with admin policy consent, exchanged. */
    const managedExchange = async () => {
      const minted = await request(origin, `/api/v1/workspaces/${fleet}/deployment-api-tokens`, {
        method: "POST",
        token: owner,
        body: { label: "rollout", purpose: "desktop-enrollment", email: `owner@${slug}.test`, policyConsent: "admin" },
      });
      assert.equal(minted.status, 201, minted.raw);
      const exchanged = await request(origin, EXCHANGE, {
        method: "POST",
        body: { enrollment_key: minted.body.accessToken, client_name: "Agent Relay Desktop", desktop_host_name: "build-01" },
      });
      assert.equal(exchanged.status, 200, exchanged.raw);
      assert.equal(exchanged.body.managed, true);
      return exchanged.body as Record<string, any>;
    };
    /** Writes a value straight into storage, bypassing PUT (which refuses it outside the operator organization). */
    const plant = async (value: unknown) => {
      await database.query(
        `INSERT INTO capture_policies (organization_id, revision, settings)
         VALUES ($1, 1, '{}'::jsonb) ON CONFLICT (organization_id) DO NOTHING`,
        [organizationId],
      );
      await database.query(
        `UPDATE capture_policies
            SET workspace_settings = workspace_settings || jsonb_build_object('capture', jsonb_build_object('locked', $2::jsonb))
          WHERE organization_id = $1`,
        [organizationId, JSON.stringify({ [KEY]: value })],
      );
    };
    const storedWorkspaceSettings = async () => (await database.query<{ workspace_settings: Record<string, unknown> }>(
      "SELECT workspace_settings FROM capture_policies WHERE organization_id = $1",
      [organizationId],
    )).rows[0]?.workspace_settings;
    return {
      organizationId, fleet, sibling, owner, ownerOnSibling,
      put, get, accessMe, managedExchange, plant, storedWorkspaceSettings,
    };
  };

  const setOperator = (organizationId: string) => database.query(
    `INSERT INTO installation_bootstrap (installation_slot, organization_id) VALUES (1, $1)
     ON CONFLICT (installation_slot) DO UPDATE SET organization_id = EXCLUDED.organization_id`,
    [organizationId],
  );
  return { database, origin, organization, setOperator };
}

const lockedCapture = (locked: Record<string, unknown>) => ({ sections: { capture: { locked } } });

test("periodic_publish_seconds: validation, omission versus zero, locked only", async (t) => {
  const env = await setup(t, "single");
  // Single tenancy, one organization: it is the operator organization.
  const org = await env.organization("Internal");

  const refused: unknown[] = [0, -1, 3601, 2.5, "30", null, true, [30], { seconds: 30 }, Number.MAX_SAFE_INTEGER];
  for (const value of refused) {
    const response = await org.put(lockedCapture({ [KEY]: value }));
    assert.equal(response.status, 400, `${JSON.stringify(value)}: ${response.raw}`);
    assert.equal(response.body.error, "invalid_policy");
    assert.match(response.body.message, RANGE);
  }
  // Defaults tier: refused like every capture key, including explicit 0 and a valid value.
  for (const value of [0, 30]) {
    const response = await org.put({ sections: { capture: { defaults: { [KEY]: value } } } });
    assert.equal(response.status, 400, response.raw);
    assert.equal(response.body.error, "invalid_policy");
    assert.match(response.body.message, /periodic_publish_seconds: capture keys are always locked/);
  }
  // Locked and defaults together: still refused.
  const both = await org.put({ sections: { capture: { locked: { [KEY]: 30 }, defaults: { [KEY]: 30 } } } });
  assert.equal(both.status, 400);
  assert.equal(both.body.error, "invalid_policy");
  // The v1 capture route knows nothing of it.
  const v1 = await request(env.origin, `/api/v1/organizations/${org.organizationId}/capture-policy`, {
    method: "PUT", token: BOOTSTRAP, body: { settings: { [KEY]: 30 } },
  });
  assert.equal(v1.status, 400);
  assert.equal(v1.body.error, "invalid_policy");
  assert.match(v1.body.message, /Unknown capture policy key: periodic_publish_seconds/);
  // Nothing was written.
  assert.equal((await org.get()).body.revision, 1);

  // Omitted: valid and off (absent), in either tier, beside other capture keys.
  const omitted = await org.put({ sections: { capture: { locked: { sharing_mode: "selected" }, defaults: {} } } });
  assert.equal(omitted.status, 200, omitted.raw);
  assert.deepEqual(omitted.body.sections.capture, { locked: { sharing_mode: "selected" }, defaults: {} });
  assert.equal(Object.hasOwn(omitted.body.sections.capture.locked, KEY), false);
  // Unset storage keeps its exact shape: no capture entry in workspace_settings.
  assert.equal(Object.hasOwn((await org.storedWorkspaceSettings())!, "capture"), false);

  // A `__proto__` key in capture.locked is refused, and the stored capture is untouched.
  const before = (await org.get()).body;
  const proto = await org.put(JSON.parse('{"sections":{"capture":{"locked":{"__proto__":{}}}}}'));
  assert.equal(proto.status, 400, proto.raw);
  assert.equal(proto.body.error, "invalid_policy");
  assert.match(proto.body.message, /Unknown capture policy key: __proto__/);
  assert.deepEqual((await org.get()).body, before);

  // Bounds accepted.
  for (const value of [1, 3600]) {
    const response = await org.put(lockedCapture({ [KEY]: value }));
    assert.equal(response.status, 200, response.raw);
    assert.equal(response.body.sections.capture.locked[KEY], value);
  }
});

test("periodic_publish_seconds: stored apart from the v1 capture policy, served to no workspace", async (t) => {
  const env = await setup(t, "single");
  const org = await env.organization("Internal");
  const capturePath = `/api/v1/organizations/${org.organizationId}/capture-policy`;
  const v1State = async () => {
    const policy = await readCapturePolicy(env.database, org.organizationId);
    return {
      route: (await request(env.origin, capturePath, { token: BOOTSTRAP })).body,
      me: (await org.accessMe(org.owner)).body.policy,
      verdicts: [undefined, "0", String(policy.revision)].map((header) => uploadPolicyVerdict(policy, header)),
    };
  };

  // Only the key set: the v1 policy stays unset, so uploads still need no revision.
  const before = await v1State();
  const fleetBefore = (await org.accessMe(org.owner)).body;
  const only = await org.put(lockedCapture({ [KEY]: 30 }));
  assert.equal(only.status, 200, only.raw);
  assert.equal(only.body.revision, 2);
  assert.deepEqual(only.body.sections.capture, { locked: { [KEY]: 30 }, defaults: {} });
  assert.deepEqual(await v1State(), before);
  assert.deepEqual(before.verdicts, ["unset", "unset", "unset"]);
  assert.deepEqual(await org.storedWorkspaceSettings(), {
    capture: { locked: { [KEY]: 30 } },
    spawn: { locked: {}, defaults: {} },
    join: { locked: {}, defaults: {} },
    delivery: { locked: {}, defaults: {} },
    analytics: { locked: {}, defaults: {} },
  });
  // The organization route (the operator's own admins) shows what is stored.
  assert.deepEqual((await org.get()).body.sections.capture, { locked: { [KEY]: 30 }, defaults: {} });
  // access/me: not served, in the fleet workspace or its sibling; only the workspace revision moved.
  const fleetAfter = (await org.accessMe(org.owner)).body;
  assert.deepEqual(fleetAfter, {
    ...fleetBefore,
    workspace_policy: { ...fleetBefore.workspace_policy, revision: 2 },
  });
  assert.deepEqual((await org.accessMe(org.ownerOnSibling, org.sibling)).body.workspace_policy.sections.capture,
    { locked: {}, defaults: {} });

  // Beside a v1 key: the v1 policy, its revision and the upload verdicts match the key being absent.
  const withoutKey = await org.put(lockedCapture({ sharing_mode: "selected" }));
  assert.equal(withoutKey.status, 200, withoutKey.raw);
  const absent = await v1State();
  assert.deepEqual(absent.verdicts, ["missing", "stale", "current"]);
  const withKey = await org.put(lockedCapture({ sharing_mode: "selected", [KEY]: 600 }));
  assert.equal(withKey.status, 200, withKey.raw);
  assert.equal(withKey.body.revision, withoutKey.body.revision + 1);
  assert.deepEqual(withKey.body.sections.capture.locked, { sharing_mode: "selected", [KEY]: 600 });
  assert.deepEqual(await v1State(), absent);
  assert.deepEqual((await org.accessMe(org.owner)).body.workspace_policy.sections.capture,
    { locked: { sharing_mode: "selected" }, defaults: {} });

  // A PUT that omits it removes it (full replace); DELETE clears it.
  const dropped = await org.put(lockedCapture({ sharing_mode: "selected" }));
  assert.deepEqual(dropped.body.sections.capture.locked, { sharing_mode: "selected" });
  assert.equal(Object.hasOwn((await org.storedWorkspaceSettings())!, "capture"), false);
  await org.put(lockedCapture({ [KEY]: 30 }));
  const cleared = await request(env.origin, `/api/v1/organizations/${org.organizationId}/workspace-policy`, {
    method: "DELETE", token: BOOTSTRAP,
  });
  assert.equal(cleared.status, 200, cleared.raw);
  assert.deepEqual(cleared.body.sections.capture, { locked: {}, defaults: {} });

  // Audit names the key, never the value.
  const targets = (await env.database.query<{ target: string }>(
    `SELECT target FROM admin_audit_events WHERE organization_id = $1 AND action = 'workspace_policy.set'`,
    [org.organizationId],
  )).rows.map((row) => row.target);
  assert.ok(targets.includes(`${org.organizationId} revision=2 keys=capture.periodic_publish_seconds`), targets.join("\n"));
  for (const target of targets) assert.doesNotMatch(target.slice(org.organizationId.length), /=30\b|:30\b/);
});

test("periodic_publish_seconds: operator organization only; a planted value is never served", async (t) => {
  const env = await setup(t, "multi");
  const internal = await env.organization("Internal");
  const customer = await env.organization("Customer");

  // No operator organization recorded yet: nobody may set it.
  for (const org of [internal, customer]) {
    const response = await org.put(lockedCapture({ [KEY]: 30 }));
    assert.equal(response.status, 403, response.raw);
    assert.equal(response.body.error, "operator_organization_only");
    assert.match(response.body.message, /periodic_publish_seconds may be set only in the operator organization/);
  }

  await env.setOperator(internal.organizationId);
  // A customer organization is refused, even beside valid keys; an invalid value is still invalid_policy first.
  const refused = await customer.put(lockedCapture({ sharing_mode: "selected", [KEY]: 30 }));
  assert.equal(refused.status, 403, refused.raw);
  assert.equal(refused.body.error, "operator_organization_only");
  assert.equal((await customer.put(lockedCapture({ [KEY]: 0 }))).body.error, "invalid_policy");
  assert.equal((await customer.get()).body.revision, 1);
  // Without the key a customer organization writes as before.
  assert.equal((await customer.put(lockedCapture({ sharing_mode: "selected" }))).status, 200);

  // The operator organization stores it; its own workspaces (fleet and sibling) are not served it.
  const stored = await internal.put(lockedCapture({ [KEY]: 30 }));
  assert.equal(stored.status, 200, stored.raw);
  assert.equal(stored.body.sections.capture.locked[KEY], 30);
  for (const [token, workspaceId] of [[internal.owner, internal.fleet], [internal.ownerOnSibling, internal.sibling]] as const) {
    const me = await internal.accessMe(token, workspaceId);
    assert.equal(me.status, 200, me.raw);
    assert.deepEqual(me.body.workspace_policy.sections.capture, { locked: {}, defaults: {} });
    assert.deepEqual(me.body.policy.settings, {});
  }
  const operatorManaged = await internal.managedExchange();
  assert.deepEqual(operatorManaged.workspace_policy.sections.capture, { locked: {}, defaults: {} });

  // A managed customer workspace with a planted value: access/me (v1 and v2), the enrollment
  // exchange and the organization route are byte-identical to the key being absent.
  const managedBefore = await customer.managedExchange();
  const managedToken = managedBefore.access_token as string;
  const snapshot = async () => ({
    managedMe: (await customer.accessMe(managedToken)).raw,
    ownerMe: (await customer.accessMe(customer.owner)).raw,
    siblingMe: (await customer.accessMe(customer.ownerOnSibling, customer.sibling)).raw,
    route: (await customer.get()).raw,
  });
  const absent = await snapshot();
  assert.equal(JSON.parse(absent.managedMe).workspace_policy.managed, true);
  for (const value of [30, 0, 9999, "30"]) {
    await customer.plant(value);
    assert.deepEqual(await snapshot(), absent, JSON.stringify(value));
    const managedAfter = await customer.managedExchange();
    assert.deepEqual(managedAfter.workspace_policy, managedBefore.workspace_policy, JSON.stringify(value));
  }
});

test("periodic_publish_seconds: single tenancy with more than one organization has no operator", async (t) => {
  const env = await setup(t, "single");
  const first = await env.organization("First");
  assert.equal((await first.put(lockedCapture({ [KEY]: 30 }))).status, 200);
  // An installation switched back from multi tenancy: the app refuses a second organization, so plant one.
  await env.database.query("INSERT INTO organizations (id, name) VALUES ($1, 'Second')", [randomUUID()]);
  const response = await first.put(lockedCapture({ [KEY]: 30 }));
  assert.equal(response.status, 403, response.raw);
  assert.equal(response.body.error, "operator_organization_only");
  // The first organization's stored value is no longer shown on its organization route.
  assert.deepEqual((await first.get()).body.sections.capture, { locked: {}, defaults: {} });
});
