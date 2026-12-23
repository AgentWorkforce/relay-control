/**
 * Local development harness: runs the API against an in-process PGlite
 * database (optionally persisted with DEV_PGLITE_DIR), seeds one
 * organization/workspace, and prints the IDs needed to approve a browser
 * login. Never use this in production; the default uses fixed development secrets.
 * DEV_CONTROL_CONFIG_FILE selects a private real-Engine composition instead:
 * no seeded tenant; use the normal HTTP bootstrap and device approval APIs.
 *
 *   npx tsx scripts/dev-server.ts            # http://127.0.0.1:8787
 *   PORT=9000 DEV_PGLITE_DIR=.dev-db npx tsx scripts/dev-server.ts
 */
import { createServer } from "node:http";
import { PGlite } from "@electric-sql/pglite";
import { createApp } from "../src/app.js";
import { createAdminModule } from "../src/admin/routes.js";
import type { SelfhostConfig } from "../src/config.js";
import type { Database, SqlExecutor, SqlResult } from "../src/database.js";
import { defaultFlowsConfig } from "../src/flows/config.js";
import { FlowsStore } from "../src/flows/store.js";
import { migrate } from "../src/migrations.js";
import { ControlPlaneStore } from "../src/store.js";
import { pathToFileURL } from 'node:url';
import type { ChiefBackend } from '../src/chief/routes.js';
import { prepareDevDataDirectory, readDevControlConfig } from './dev-control-config.js';

class PGliteDatabase implements Database {
  constructor(readonly client: PGlite) {}
  async query<T extends Record<string, unknown>>(sql: string, params: unknown[] = []): Promise<SqlResult<T>> {
    const result = params.length ? await this.client.query<T>(sql, params) : await this.client.query<T>(sql);
    return { rows: result.rows };
  }
  async transaction<T>(run: (transaction: SqlExecutor) => Promise<T>): Promise<T> {
    return this.client.transaction(async (tx) => run({
      query: async <R extends Record<string, unknown>>(sql: string, params: unknown[] = []) => {
        const result = params.length ? await tx.query<R>(sql, params) : await tx.query<R>(sql);
        return { rows: result.rows };
      },
      exec: async (sql: string) => {
        await tx.exec(sql);
      },
    }));
  }
  async close(): Promise<void> {
    await this.client.close();
  }
  async exec(sql: string): Promise<void> {
    await this.client.exec(sql);
  }
}

const port = Number(process.env.PORT ?? "8787");
const origin = `http://127.0.0.1:${port}`;
if (process.env.NODE_ENV === "production") {
  throw new Error("The development server cannot run with NODE_ENV=production");
}
const explicit = process.env.DEV_CONTROL_CONFIG_FILE
  ? readDevControlConfig(process.env.DEV_CONTROL_CONFIG_FILE)
  : null;
if (explicit && !process.env.DEV_PGLITE_DIR) {
  throw new Error("The real-Engine development composition requires DEV_PGLITE_DIR");
}
if (process.env.DEV_PGLITE_DIR) prepareDevDataDirectory(process.env.DEV_PGLITE_DIR, explicit);
const bootstrapToken = explicit?.bootstrapToken ?? "dev-bootstrap-token-0123456789abcdef";
const database = new PGliteDatabase(new PGlite(process.env.DEV_PGLITE_DIR));
await migrate(database);

const config: SelfhostConfig = {
  databaseUrl: "pglite",
  publicBaseUrl: explicit ? origin : process.env.SELFHOST_PUBLIC_URL ?? origin,
  relaycastUrl: explicit?.relaycastOrigin ?? "http://127.0.0.1:1",
  relaycastPublicUrl: explicit?.relaycastOrigin ?? "https://relaycast.dev-selfhost.company",
  relayhistoryUrl: "http://127.0.0.1:1",
  relayhistoryPublicUrl: "https://history.dev-selfhost.company",
  sessionReadApi: { url: "http://127.0.0.1:1", publicUrl: "https://history.dev-selfhost.company", secret: "session-read-secret-".repeat(2) },
  bootstrapToken,
  encryptionKeyring: { active: { id: "dev", key: explicit?.encryptionKey ?? Buffer.alloc(32, 1) } },
  port,
  host: "127.0.0.1",
  internalServiceToken: null,
  oauthRedirectUrl: `${explicit ? origin : process.env.SELFHOST_PUBLIC_URL ?? origin}/api/v1/integrations/oauth/callback`,
  dashboardUrl: explicit ? `${origin}/` : process.env.SELFHOST_DASHBOARD_URL ?? `${process.env.SELFHOST_PUBLIC_URL ?? origin}/`,
};
const store = new ControlPlaneStore(database, config.encryptionKeyring, 1);
const flows = new FlowsStore(database, config.encryptionKeyring, defaultFlowsConfig(), config.relaycastPublicUrl);
const admin = createAdminModule({
  flowMembership: (workspaceId,userId)=>store.workspaceMembershipForUser(workspaceId,userId),
  config,
  database,
  keyring: config.encryptionKeyring,
  runtimeCredentialVerifier: (t) => flows.verifyRuntimeCredential(t),
});
// Explicit operator-selected local provider. Never a browser-controlled module or auth bypass.
const chief: ChiefBackend | undefined = process.env.DEV_CHIEF_MODULE
  ? await (await import(pathToFileURL(process.env.DEV_CHIEF_MODULE).href)).createChiefBackend({
      dataDir: process.env.DEV_CHIEF_DATA_DIR,
    })
  : undefined;
const app = createApp({ config, store, flows, admin, chief });
const server = createServer((request, response) => {
  const path = request.url?.split("?")[0];
  if (explicit && request.method === "POST" &&
      ["/api/v1/fleet/nodes/claim", "/cloud/api/v1/fleet/nodes/claim"].includes(path ?? "")) {
    response.once("finish", () => console.log(JSON.stringify({
      event: "node_claim_response", status: response.statusCode, at: new Date().toISOString(),
    })));
  }
  return app(request, response);
});
server.requestTimeout = 0;

if (explicit) {
  server.listen(port, "127.0.0.1", () => {
    console.log(JSON.stringify({ origin, tenantBootstrap: "normal-http", relaycastOrigin: explicit.relaycastOrigin }));
  });
} else {
  const existing = await store.listOrganizations();
  let organizationId = existing[0]?.id as string | undefined;
  let ownerId: string | undefined;
  if (!organizationId) {
    const org = await store.createOrganization({ name: "Dev", ownerEmail: "owner@dev.test", ownerName: "Dev Owner" });
    organizationId = org.id;
    ownerId = org.owner.id;
    await store.createWorkspace({
      organizationId,
      name: "Default",
      relaycastWorkspaceId: "dev-relaycast",
      relaycastApiKey: process.env.DEV_RELAYCAST_API_KEY ?? "rk_live_dev_placeholder",
    });
  } else {
    ownerId = (await store.listMemberships(organizationId)).find((m) => m.role === "owner")?.userId as string;
  }
  const workspaceId = (await store.listWorkspaces(organizationId))[0]!.id as string;

  server.listen(port, "127.0.0.1", () => {
    console.log(JSON.stringify({ origin, organizationId, ownerId, workspaceId }));
  });
}
