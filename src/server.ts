#!/usr/bin/env node
import { configForOrganization, sessionAccessForOrganization } from "./sessions/gated-organizations.js";
import { shepherdGithub } from "./shepherd/read-app.js";
import { ownerInbox } from "./human-inbox/requests.js";
import { ConnectStore } from "./connect/store.js";
import { connectMaintenanceTasks } from "./connect/maintenance.js";
import { createConnectWake } from "./connect/wake.js";
import { assistantMaintenance, assistantNotices, createHostedAssistants } from "./assistants/setup.js";
import { createInboxAlertJob } from "./human-inbox/alert-job.js";
import { createInboxMaintenance } from "./human-inbox/maintenance.js";
import { decryptSecret } from "./crypto.js";
import { DesktopSkip } from "./skip/desktop.js";
import { skipProvider } from "./skip/provider.js";
import { ChatEventsWorker } from "./mcp/chatgpt-events/worker.js";
import { ownerLockFetch } from "./mcp/owner-lock-deadline.js";
import { composeOpAuthority } from "./op-authority.js";
import { setTimeout as delay } from "node:timers/promises";
import { once } from "node:events";
import { createServer } from "node:http";
import { createIntrospectionTlsServer, INTROSPECTION_TLS_PORT } from "./auth/introspection-tls.js";
import { browserOriginsFor, createApp } from "./app.js";
import { createFactoryModule } from "./factory/routes.js";
import { createAdminModule } from "./admin/routes.js";
import { recordAudit } from "./admin/audit.js";
import { configFingerprint, loadConfig, SELFHOST_API_VERSION } from "./config.js";
import { PostgresDatabase } from "./database.js";
import { ControlPlaneStore } from "./store.js";
import { createFlowsStore } from "./flows/factory.js";
import { lazyFlowsStore } from "./flows/lazy.js";
import { loadTelemetryConfig } from "./telemetry/config.js";
import { createTelemetryModule } from "./telemetry/module.js";
import { loadIdentityConfig } from "./identity/config.js";
import { IdentityStore } from "./identity/store.js";
import { smtpMailer } from "./identity/mailer.js";
import { createIdentityModule } from "./identity/routes.js";
import { relaycastProvisioner, startBootstrap } from "./identity/bootstrap.js";
import { FEATURES, gateCredentialVerifier, loadSelectedFeatures, sessionSharesEnabled } from "./features.js";
import { PipelineShareCheck } from "./sessions/pipeline-share-check.js";
import { loadAmpConfig } from "./amp/config.js";
import { createAmpModule } from "./amp/module.js";
import { loadReplicasConfig } from "./replicas/config.js";
import { createReplicasModule } from "./replicas/module.js";
import { ReplicasSyncSweep } from "./replicas/sync-sweep.js";
import { CapyBindings } from "./capy/bindings.js";
import { CapyCleanup,capyCleanupFetch } from "./capy/cleanup.js";
import { FlowsWorkspaceDeletions } from "./flows-workspace-delete.js";
import { PostgresEventsShimStore } from "./events-shim/store.js";
import { EventsShimWakeSweeper } from "./events-shim/sweeper.js";
import { agentDmFetch, releaseOrphanedAgentLinks, type AgentLinkDeps } from "./events-shim/agent-link.js";
import { createCapyRuntime } from "./capy/runtime.js";
import { buildProviderProbes } from "./providers/probes.js";
import { McpOAuthTeardown,mcpOAuthTeardownFetch } from "./mcp/oauth/teardown.js";
import { LaunchRetirement } from "./mcp/launch-retirement.js";
import { HistoryPump, shepherdHistoryRouting } from "./shepherd/history.js";
import { ShepherdReconciler } from "./shepherd/reconcile.js";
import { mcpOAuthActive } from "./mcp/oauth/config.js";
import { mcpOAuthActiveNotice } from "./mcp/oauth/routes.js";
import { GrokRoutines, grokRoutinesOptions } from "./mcp/grok-routines.js";
import { createRelaycastClient } from "./messaging/relaycast.js";
import { loadAnalyticsConfig } from "./analytics/config.js";
import {
  buildAnalytics,
  emitConfigLoaded,
  emitServiceStarted,
  emitStopping,
} from "./analytics/lifecycle.js";
import { createDelegationRetention } from "./delegation/retention.js";
import { createApprovalDecisionNotifier } from "./delegation/approval-decision-notice.js";
import { createTaskLoop, taskLoopConfig } from "./mcp/relay-task-loop.js";
import { RELAY_TASKS_SENDER, sendAsSystemSender } from "./messaging/support-identity.js";
import { relaycastQuoteRedactor } from "./delegation/service.js";
import { sessionAccessConfigured } from "./sessions/access.js";
import { sessionAudienceEngine } from "./sessions/audience-runtime.js";
import { DIRECTORY_RENEW_CONCURRENCY, DIRECTORY_RENEW_HUNG_MS, DIRECTORY_RENEW_INTERVAL_MS, DIRECTORY_RENEW_WORKSPACE_MS, renewalQueue, renewWorkspaceDirectories } from "./sessions/directory-renewal.js";
import { publishWorkspaceDirectory, workspaceDirectory } from "./sessions/group-share.js";
import { directoryRenewalWorkspaceIds, syncTeamDirectory } from "./teams/directory-sync.js";
import { teamSyncBackfill } from "./teams/team-sync-backfill.js";
import { createMessagingPolicySync, relaycastMessagingPolicyEngine } from "./messaging/messaging-policy-sync.js";
import { loadWorkloadRuntime } from "./wag/runtime.js";

const config = loadConfig();
// An unknown SELFHOST_FEATURES name stops startup.
const features = loadSelectedFeatures();
console.log("[selfhost-api] features selected", FEATURES.filter((feature) => features[feature]));
const database = new PostgresDatabase(config.databaseUrl);

// bootstrap-signup lane: first-boot org/workspace, OIDC/email sign-in, invites.
const identityConfig = loadIdentityConfig();
// Creates Relaycast workspaces for the bootstrap and (multi mode) personal
// and self-serve organizations, plus lazy bindings for imported Cloud
// workspaces; null without RELAYCAST_INTERNAL_SECRET.
const provisioner = identityConfig.relaycastInternalSecret
  ? relaycastProvisioner(config.relaycastUrl, identityConfig.relaycastInternalSecret)
  : null;
// A new workspace has team sync on only where relaygate serves per-session
// access: elsewhere nothing reads team groups, and a direct Reader refuses a
// team-scoped workspace's work groups (docs/team-scoped-sessions.md).
const newWorkspace = { teamSync: (organizationId: string) => sessionAccessForOrganization(config, organizationId) };
const store = new ControlPlaneStore(database, config.encryptionKeyring, undefined, {
  tenancy: identityConfig.tenancy.mode,
  relaycastProvisioner: provisioner,
  newWorkspace,
});
// A Deployment and its migration Job can start concurrently. Fail before
// constructing any modules with timers, binding either listener or delivering
// effects. The process supervisor can restart this replica after commit.
if (sessionSharesEnabled()) store.enableSharePersonalOrigin();
const startupReadiness = await store.readiness();
if (!startupReadiness.ready) {
  await database.close();
  throw new Error(`Control startup refused (${startupReadiness.reason}): ${startupReadiness.message}`);
}

const identityStore = new IdentityStore(database, config.encryptionKeyring, {
  inviteTtlMs: identityConfig.inviteTtlMs,
  autoJoinDomains: identityConfig.autoJoinDomains,
  tenancy: identityConfig.tenancy,
  ...(provisioner ? { provisioner } : {}),
  issueSession: (tx, session) => store.issueBrowserSession(tx, session),
  newWorkspace,
  // SELFHOST_ADMIN_EMAILS; the SELFHOST_BOOTSTRAP_ADMIN_EMAIL alias is the boot-time owner.
  adminEmails: identityConfig.bootstrap?.adminEmails.filter((email) => email !== identityConfig.bootstrap?.adminEmail) ?? [],
});
const mailer = identityConfig.smtp ? smtpMailer(identityConfig.smtp) : null;
const identity = createIdentityModule({
  config: identityConfig,
  identityStore,
  controlStore: store,
  database,
  keyring: config.encryptionKeyring,
  dashboardUrl: config.dashboardUrl,
  mailer,
  enrollmentSelfMint: config.enrollmentSelfRenewal !== false,
});
const flows = lazyFlowsStore(() => {
  const instance = createFlowsStore(database, config);
  instance.cliCredentials = admin.logins;
  return instance;
});
const admin = createAdminModule({
  flowMembership: (workspaceId, userId) => store.workspaceMembershipForUser(workspaceId, userId),
  config,
  database,
  keyring: config.encryptionKeyring,
  // Flows worker credentials may read their own workspace's runtime environment.
  // Refused with the Flows feature code while Flows is not selected.
  runtimeCredentialVerifier: gateCredentialVerifier((t: string) => flows().verifyRuntimeCredential(t), features, "flows"),
});
// Selected Flows retains startup validation; core does not parse optional config.
if (features.flows) flows();
const telemetryConfig = loadTelemetryConfig(process.env, {
  probes: [
    { name: "relaycast", url: `${config.relaycastUrl}/health` },
    // History is the sessions pipeline read API, which serves only /healthz.
    { name: "relayhistory", url: `${config.relayhistoryUrl}/healthz` },
  ],
});
const relaycontrolVersion = config.imageVersion ?? SELFHOST_API_VERSION;
const telemetry = createTelemetryModule({
  config: telemetryConfig,
  database,
  keyring: config.encryptionKeyring,
  relaycontrolVersion,
  relaycastUrl: config.relaycastUrl,
  audit: (event) => recordAudit(database, event),
  tenancy: identityConfig.tenancy.mode,
});
// Amp control: off unless SELFHOST_AMP_ENABLED=true; off starts no worker.
const amp = createAmpModule({ amp: loadAmpConfig(process.env), config, database });
// Replicas agents: off unless SELFHOST_REPLICAS_ENABLED=true.
const replicas = createReplicasModule({
  replicas: loadReplicasConfig(process.env),
  config,
  database,
  // The store's lazy binding: only the environment-level MCP enrolment provisions an unbound workspace.
  relaycastBinding: (id) => store.relaycastBinding(id),
  log: (event) => console.warn("[replicas] relay provisioning failed", event),
});
// Environment sync sweep: only with Replicas on and SELFHOST_REPLICAS_SYNC_INTERVAL_SECONDS > 0.
const replicasSync = replicas.config.enabled && (replicas.config.syncIntervalSeconds ?? 0) > 0
  ? new ReplicasSyncSweep({
      replicas: replicas.deps,
      intervalSeconds: replicas.config.syncIntervalSeconds!,
      log: (event) => console.warn("[replicas] environment sync deferred", event),
    })
  : null;
// Cleanup runs with new Capy work still off; it has no provider dispatch path.
const capyCleanup=new CapyCleanup({database,bindings:new CapyBindings({
  database,keyring:config.encryptionKeyring,runtime:createCapyRuntime(),
  relaycast:createRelaycastClient({internalOrigin:config.relaycastUrl,fetchImpl:capyCleanupFetch()}),
}),log:event=>console.warn("[capy] cleanup deferred",event)});
// relayfile-control Flows data: deletes queued with each workspace delete. Unset queues nothing.
const flowsWorkspaceDeletions = config.flowsWorkspaceDelete
  ? new FlowsWorkspaceDeletions({
      database,
      endpoint: config.flowsWorkspaceDelete,
      log: (event) => console.warn("[flows] workspace delete deferred", event),
    })
  : null;
// Events shim: recover webhook wakes a Relaycast outage left pending. Off with the feature.
// Agent links (docs/events-shim.md): their forwards become relay DMs, and deleted inboxes' senders are released.
const eventsShimAgentLinks: AgentLinkDeps | null = features.events_shim
  ? {
      database,
      keyring: config.encryptionKeyring,
      relaycast: createRelaycastClient({ internalOrigin: config.relaycastUrl }),
      store: new PostgresEventsShimStore(database, config.encryptionKeyring),
    }
  : null;
const eventsShimSweeper = eventsShimAgentLinks
  ? new EventsShimWakeSweeper({
      store: eventsShimAgentLinks.store,
      fetchImpl: agentDmFetch(eventsShimAgentLinks),
      releaseOrphans: () => releaseOrphanedAgentLinks(eventsShimAgentLinks),
      log: (event) => console.warn("[events-shim] wake sweep deferred", event),
    })
  : null;
const mcpOAuthTeardown = new McpOAuthTeardown({
  database,keyring:config.encryptionKeyring,
  client:createRelaycastClient({internalOrigin:config.relaycastUrl,fetchImpl:mcpOAuthTeardownFetch()}),
});
const launchRetirement = new LaunchRetirement({
  database, keyring: config.encryptionKeyring,
  client: createRelaycastClient({ internalOrigin: config.relaycastUrl, fetchImpl: mcpOAuthTeardownFetch() }),
});
const grokRoutines = new GrokRoutines(grokRoutinesOptions(config, {
  database, tenancyMode: store.tenancy, client: createRelaycastClient({ internalOrigin: config.relaycastUrl }),
}));
const historyPump = mcpOAuthActive(config) && config.mcpOAuth?.eventsEnabled &&
  config.mcpOAuth.pumpEnabled && config.mcpOAuth.shepherds?.some(b => b.historySync)
  ? new HistoryPump(database, config) : null;
const chatEventsWorker = mcpOAuthActive(config) ? new ChatEventsWorker({
  pumpEnabled: config.mcpOAuth?.pumpEnabled === true,
  shepherds: config.mcpOAuth?.shepherds, historyOrigin: shepherdHistoryRouting(config),
  database, keyring: config.encryptionKeyring,
  client: createRelaycastClient({ internalOrigin: config.relaycastUrl, fetchImpl: ownerLockFetch(mcpOAuthTeardownFetch()) }),
  ...(config.relaygatePublicUrl ? { gate: createRelaycastClient({ internalOrigin: config.relaygatePublicUrl, fetchImpl: ownerLockFetch(mcpOAuthTeardownFetch()) }) } : {}),
}) : null;
const shepherdReconciler = mcpOAuthActive(config) && config.mcpOAuth?.eventsEnabled &&
  config.mcpOAuth.pumpEnabled && config.mcpOAuth.shepherds?.length
  ? new ShepherdReconciler(database, config.mcpOAuth.shepherds, config.shepherdReadApp ? shepherdGithub(config.shepherdReadApp, globalThis.fetch) : {
    fetchImpl: globalThis.fetch,
    token: async workspaceId => {
      if (!admin) return null;
      try {
        return (await admin.connections.runtimeToken({workspaceId,provider:"github",
          actor:{kind:"service",subject:"relay-task-pr-state"}})).accessToken;
      } catch { return null; }
    },
  }, chatEventsWorker?.options, config.mcpOAuth.stagingCiIntake) : null;
// Factory sessions: routes 404 and the worker stays off unless SELFHOST_FACTORY_ENABLED.
const factory = createFactoryModule({
  config,
  database,
  messaging: { database, keyring: config.encryptionKeyring, relaycastUrl: config.relaycastUrl },
  browserOrigins: browserOriginsFor(config),
});
// Product analytics: a separate, bounded port. Export failures never fail the product.
const analyticsConfig = loadAnalyticsConfig(process.env);
const analytics = buildAnalytics(analyticsConfig);
emitConfigLoaded(analytics, {
  telemetry: telemetryConfig,
  signIn: {
    oidc: identityConfig.oidc !== null,
    emailLink: identityConfig.emailLogin,
    smtp: identityConfig.smtp !== null,
  },
  // Report whether optional Flows is actually selected.
  flowsEnabled: features.flows,
  operatorOAuthApps: Object.keys(config.operatorOAuthApps ?? {}).length,
});
// Owner delegates: quote retention and grant expiry, independent of traffic.
const delegationRetention = createDelegationRetention({
  database: store.database,
  relaycastRedact: relaycastQuoteRedactor({ relaycastUrl: config.relaycastUrl,
    internalSecret: identityConfig.relaycastInternalSecret }),
  relaycastBinding: (workspaceId) => store.existingRelaycastBinding(workspaceId),
});
// Owner approval requests: expire due ones and wake each requester and subscriber when one is decided or expires.
const approvalDecisionNotifier = createApprovalDecisionNotifier({
  database: store.database,
  relaycastUrl: config.relaycastUrl,
  internalSecret: identityConfig.relaycastInternalSecret,
  relaycastBinding: (workspaceId) => store.existingRelaycastBinding(workspaceId),
});
// Relay task loop closure (docs/relay-tasks.md): stall nudges, escalation, the task-event
// outbox consumer and background PR/CI sync. Off unless RELAY_TASK_LOOP_ENABLED=true.
const taskLoopSettings = taskLoopConfig(process.env);
const taskLoopRelaycast = createRelaycastClient({ internalOrigin: config.relaycastUrl });
const taskLoop = features.launch && taskLoopSettings.enabled ? createTaskLoop({
  database: store.database,
  config: taskLoopSettings.config,
  binding: (workspaceId) => store.existingRelaycastBinding(workspaceId),
  // Called only from sweeps, after `inbox` below is constructed.
  inbox: { cancel: (owner, id, actor) => inbox.cancel(owner, id, actor) },
  send: (workspace, input, authorized) => sendAsSystemSender({ database: store.database, relaycast: taskLoopRelaycast,
    gateOnly: Boolean(config.relaygatePublicUrl) }, workspace, RELAY_TASKS_SENDER, input, authorized),
  github: {
    fetchImpl: globalThis.fetch,
    // The workspace's GitHub connection when it has one; otherwise the public API (public repositories only).
    token: async (workspaceId: string) => {
      try {
        return (await admin.connections.runtimeToken({ workspaceId, provider: "github",
          actor: { kind: "service", subject: "relay-task-pr-state" } })).accessToken;
      } catch {
        return null;
      }
    },
  },
}) : null;
const providerCleanupAbort=new AbortController();
let directoryRenewalTimer: ReturnType<typeof setInterval> | null = null;
let connectExpiryTimer: ReturnType<typeof setInterval> | null = null;
let connectWakeTimer: ReturnType<typeof setInterval> | null = null;
let assistantTimer: ReturnType<typeof setInterval> | null = null;
const connectStore = features.connect ? new ConnectStore(database, () => new Date(), createConnectWake(store, {
  database, keyring: config.encryptionKeyring, relaycastUrl: config.relaycastUrl,
  relaygatePublicUrl: config.relaygatePublicUrl,
})) : null;
let providerCleanup: Promise<void> | undefined;
const providerCleanupTimer = admin?.flowProviders ? setInterval(() => {
  if (!providerCleanup) providerCleanup = admin.flowProviders!.cleanup(providerCleanupAbort.signal)
    .catch(() => console.error("[flows] provider revocation cleanup deferred"))
    .finally(() => { providerCleanup = undefined; });
}, 60_000) : null;
providerCleanupTimer?.unref();
const inbox = ownerInbox(database, config.publicBaseUrl);
const inboxMaintenance = createInboxMaintenance(
  inbox,
  createInboxAlertJob(inbox.deps, value => decryptSecret(value, config.encryptionKeyring)),
  () => database.close(),
);
const skip = skipProvider();
if (skip.close) {
  const voiceCalls = new DesktopSkip(database, skip);
  let sweeping = false;
  setInterval(async () => {
    if (sweeping) return;
    sweeping = true;
    try { await voiceCalls.closeOverdue(); }
    catch { console.error("[skip] overdue voice close sweep failed"); }
    finally { sweeping = false; }
  }, 60_000).unref();
}
// Default audience at session creation: off unless SESSION_AUDIENCE_FENCES_ENABLED=true.
const audienceEngine = sessionAudienceEngine(config, database, {
  log: (event, fields) => console.error(`[session-audience] ${event}`, fields),
});
let audienceRecoveryTimer: ReturnType<typeof setInterval> | null = null;
// Team sync on for workspaces that never chose: off unless SELFHOST_TEAM_SYNC_BACKFILL=true, and only
// where per-session access is configured (docs/team-scoped-sessions.md, "Backfilling existing workspaces").
const teamSyncBackfillPass = teamSyncBackfill({
  database,
  enabled: config.teamSyncBackfill === true,
  sessionAccess: sessionAccessConfigured(config) || Boolean(config.sessionGate),
  ...(config.sessionGate ? { organizationIds: config.sessionGate.organizationIds } : {}),
  log: (event, fields) => console.log(`[session-audience] ${event}`, fields),
});
// Messaging policy push to the Relaycast engine: off unless SELFHOST_MESSAGING_POLICY_SYNC=true,
// which config validation allows only with RELAYCAST_INTERNAL_SECRET (docs/messaging-scope.md).
const messagingPolicySync = config.messagingPolicySync && identityConfig.relaycastInternalSecret
  ? createMessagingPolicySync({
    database,
    engine: relaycastMessagingPolicyEngine({ relaycastUrl: config.relaycastUrl, internalSecret: identityConfig.relaycastInternalSecret }),
    binding: (workspaceId) => store.existingRelaycastBinding(workspaceId),
    gateOnly: config.relaygatePublicUrl !== null && config.relaygatePublicUrl !== undefined,
  })
  : null;
const workloadRuntime = await loadWorkloadRuntime(process.env.RELAY_WAG_CONFIG_FILE, config, database);
const workloadIntrospectionResourceCounts = workloadRuntime?.workloadIntrospectionCredentials.resourceCounts;
if (workloadIntrospectionResourceCounts?.length) {
  console.log("[selfhost-api] scoped workload introspection configured", { resources: workloadIntrospectionResourceCounts });
}
const workloadPruning = workloadRuntime ? setInterval(() => {
  void workloadRuntime.pruneExpired().catch(() => console.warn("[selfhost-api] workload ledger cleanup unavailable"));
}, 60_000).unref() : undefined;

const app = createApp({
  messagingPolicySync,
  sessionAudienceEngine: audienceEngine,
  workloadOAuth: workloadRuntime?.workloadOAuth,
  workloadIntrospectionCredentials: workloadRuntime?.workloadIntrospectionCredentials,
  workloadSpawnBroker: workloadRuntime?.workloadSpawnBroker,
  revokeWorkloadSpawn: workloadRuntime?.revokeWorkloadSpawn,
  skipProvider: skip,
  opAuthority: composeOpAuthority(process.env, config.publicBaseUrl, database),
  config,
  store,
  relaycastInternalSecret: identityConfig.relaycastInternalSecret,
  flows,
  admin,
  telemetry,
  identity,
  factory,
  features,
  sessionSharesEnabled: sessionSharesEnabled(),
  shareCheck: sessionSharesEnabled() && config.sessionReadApi && config.relayhistoryUrl ?
    new PipelineShareCheck(config, store) : undefined,
  amp,
  replicas,
  providerProbes: buildProviderProbes({ factory, amp, config }),
  analytics: { port: analytics, config: analyticsConfig },
  mcpOAuthTeardown,
  launchRetirement,
  grokRoutines,
  assistantEmail: mailer !== null,
});
const server = createServer(app);
// Gate-only installs: the relay-node socket bridge (GET /relay-node/v1/ws); 404 otherwise.
server.on("upgrade", (request, socket, head) => app.handleUpgrade(request, socket, head));
const bootstrapAbort = new AbortController();
// Worker queue streams are long-lived SSE responses.
server.requestTimeout = 0;
server.headersTimeout = 65_000;

let introspectionTls: ReturnType<typeof createIntrospectionTlsServer>;

async function start(): Promise<void> {
  introspectionTls = createIntrospectionTlsServer(app);
  // Bind before starting delivery workers or serving public readiness.
  if (introspectionTls) {
    introspectionTls.listen(INTROSPECTION_TLS_PORT, config.host);
    await once(introspectionTls, "listening");
    if (bootstrapAbort.signal.aborted) {
      await introspectionTls.drain();
      return;
    }
  }
  telemetry.start();
  identity.start();
  amp.start();
  capyCleanup.start();
  launchRetirement.start();
  flowsWorkspaceDeletions?.start();
  replicasSync?.start();
  eventsShimSweeper?.start();
  delegationRetention.start();
  approvalDecisionNotifier.start();
  taskLoop?.start();
  if(mcpOAuthActive(config)) {
    console.log("[selfhost-api] hosted MCP OAuth active", mcpOAuthActiveNotice());
    mcpOAuthTeardown.start();
    grokRoutines.start();
    chatEventsWorker?.start();
    historyPump?.start();
    shepherdReconciler?.start();
  }
  else if(config.mcpOAuth?.unavailable) console.warn("[selfhost-api] hosted MCP OAuth unavailable", { reason: config.mcpOAuth.unavailable.reason, detail: config.mcpOAuth.unavailable.detail });
  factory.start();
  server.listen(config.port, config.host);
  await once(server, "listening");
  if (bootstrapAbort.signal.aborted) return;
  directoryRenewalTimer = startDirectoryRenewal();
  messagingPolicySync?.start();
  teamSyncBackfillPass.start();
  if (audienceEngine) {
    // Recovery of open fence, revoke and default obligations (deny-only; never as the person).
    let recovering = false;
    audienceRecoveryTimer = setInterval(() => {
      if (recovering) return;
      recovering = true;
      void audienceEngine.runDue()
        .catch(() => console.error("[session-audience] recovery pass failed"))
        .finally(() => { recovering = false; });
    }, 15_000);
    audienceRecoveryTimer.unref();
  }
  if (connectStore) {
    const sweeps = connectMaintenanceTasks(connectStore, kind =>
      console.error(`[connect] ${kind} sweep failed`));
    connectExpiryTimer = setInterval(sweeps.cleanup, 60_000);
    connectExpiryTimer.unref();
    connectWakeTimer = setInterval(sweeps.wake, 60_000);
    connectWakeTimer.unref();
  }
  if (features.assistants) {
    const sweep = assistantMaintenance(createHostedAssistants(store, config), () =>
      console.error("[assistants] webhook sweep failed"));
    const notify = mailer ? assistantMaintenance(assistantNotices(store, config, mailer), () =>
      console.error("[assistants] email sweep failed")) : null;
    assistantTimer = setInterval(() => { void sweep(); void notify?.(); }, 5_000);
    assistantTimer.unref();
  }
  inboxMaintenance.start();
  console.log("[selfhost-api] listening", {
    host: config.host,
    port: config.port,
    config: configFingerprint(config),
    tenancy: identityConfig.tenancy,
    signIn: {
      oidc: identityConfig.oidc ? identityConfig.oidc.issuer : null,
      emailLink: identityConfig.emailLogin,
      password: identityConfig.signinMethods.includes("password"),
      smtp: identityConfig.smtp !== null,
      autoJoinDomains: identityConfig.autoJoinDomains.length,
    },
    // Off: deleting a workspace leaves any relayfile-control Flows data in place.
    flowsWorkspaceDelete: config.flowsWorkspaceDelete !== null && config.flowsWorkspaceDelete !== undefined,
    amp: {
      enabled: amp.config.enabled,
      transport: amp.config.transport !== null,
      internalJob: amp.config.internalSecret !== null,
    },
    replicas: { enabled: replicas.config.enabled },
    messagingPolicySync: messagingPolicySync !== null,
    teamSyncBackfill: config.teamSyncBackfill === true,
  });
  emitServiceStarted(analytics, {
    componentVersion: relaycontrolVersion,
    configFingerprint: configFingerprint(config),
  });
  if (identityConfig.bootstrap) {
    // In the background: Relaycast may still be starting; the API (and the
    // bootstrap-token break-glass) serve meanwhile.
    void startBootstrap({
      bootstrap: identityConfig.bootstrap,
      store: identityStore,
      provisioner,
      log: (message, fields) => console.log(`[selfhost-api] bootstrap: ${message}`, fields ?? {}),
      signal: bootstrapAbort.signal,
    });
  }
}

void start().catch(async (error: unknown) => {
  // Set first: whatever happens below, the process must not exit 0.
  process.exitCode = 1;
  console.error("[selfhost-api] startup failed", {
    error: error instanceof Error ? error.message : String(error),
  });
  if (introspectionTls?.listening) setTimeout(() => process.exit(1), 10_000).unref();
  if (server.listening) server.close();
  const tlsStopped = introspectionTls?.drain();
  // The flush deadline timer holds the process open, so this completes or
  // times out (SHUTDOWN_DEADLINE_MS) before exit.
  await Promise.all([
    tlsStopped,
    inboxMaintenance.stop(),
    historyPump?.stop(),
    shepherdReconciler?.stop(),
    emitStopping(analytics, "startup_failed", analyticsConfig.shutdownDeadlineMs),
  ]);
  await inboxMaintenance.close();
});

/** The reader this workspace's directory belongs to (docs/gated-organizations.md). */
async function directoryConfig(workspaceId: string): Promise<typeof config> {
  if (!config.sessionGate) return config;
  const { rows } = await database.query<{ organization_id: string }>(
    "SELECT organization_id FROM workspaces WHERE id = $1", [workspaceId]);
  // Deleted since it was queued: nothing to publish, and never to a guessed reader.
  if (!rows[0]) throw new Error("workspace not found");
  return configForOrganization(config, rows[0].organization_id);
}

/**
 * Republish each enabled workspace directory on the existing issuer-secret PUT.
 * An empty read API URL or secret does not start the timer, so a snapshot is
 * not advanced when it cannot be published. At most DIRECTORY_RENEW_CONCURRENCY
 * workspaces renew at once, each under its own time bound. A slow workspace
 * does not skip the others.
 * Renewal does not read the gid map. A failed workspace leaves its previous lease.
 */
function startDirectoryRenewal(): ReturnType<typeof setInterval> | null {
  const api = config.sessionReadApi;
  if (!api.url || !api.secret) return null;
  // At most DIRECTORY_RENEW_CONCURRENCY workspaces at a time, each in one slot
  // and under its own time bound; a workspace still queued or running is not
  // queued again by the next tick.
  const queue = renewalQueue(DIRECTORY_RENEW_CONCURRENCY, async (workspaceId) => {
    try {
      const result = await renewWorkspaceDirectories({
        workspaceIds: [workspaceId],
        timeoutMs: DIRECTORY_RENEW_WORKSPACE_MS,
        // Team sync first (a no-op when the workspace has it off), so a team change reaches the gate
        // within one renewal interval. A failed sync fails this workspace's renewal; its lease stays.
        snapshot: async (id) => {
          await syncTeamDirectory(database, id, {
            queryTimeoutMs: (DIRECTORY_RENEW_WORKSPACE_MS - 2_000) / 2,
            signal: AbortSignal.timeout(DIRECTORY_RENEW_HUNG_MS),
          });
          return workspaceDirectory(database, id).snapshot({
            queryTimeoutMs: (DIRECTORY_RENEW_WORKSPACE_MS - 2_000) / 2,
            signal: AbortSignal.timeout(DIRECTORY_RENEW_HUNG_MS),
          });
        },
        publish: async (snapshot) => publishWorkspaceDirectory(await directoryConfig(snapshot.workspaceId), snapshot, { leaseOnly: true }),
      });
      if (result.failed.length > 0) console.error("[directory] lease renewal failed", { workspaceId });
    } catch {
      console.error("[directory] lease renewal failed", { workspaceId });
    }
  });
  return setInterval(() => {
    void (async () => {
      try {
        // Enabled directories, plus team-synced workspaces whose first sync has not run yet.
        queue.enqueue(await directoryRenewalWorkspaceIds(database));
        // A backlog that outlasts a tick means renewal is falling behind the leases.
        if (queue.waiting > 0) console.warn("[directory] renewal backlog", { waiting: queue.waiting, active: queue.active });
      } catch {
        console.error("[directory] lease renewal failed");
      }
    })();
  }, DIRECTORY_RENEW_INTERVAL_MS).unref();
}

async function shutdown(signal: "SIGINT" | "SIGTERM"): Promise<void> {
  if (bootstrapAbort.signal.aborted) return;
  // One 10 s budget for the whole sequence: telemetry stop, analytics flush
  // (SHUTDOWN_DEADLINE_MS, at most 8 s), server.close and database.close.
  setTimeout(() => process.exit(1), 10_000).unref();
  bootstrapAbort.abort();
  // Stop admission on both listeners immediately and drain concurrently
  // with worker shutdown. Keep the database open for in-flight requests.
  const httpStopped = new Promise<void>(resolve => server.close(() => resolve()));
  const tlsStopped = introspectionTls?.drain();
  app.closeUpgrades();
  console.log("[selfhost-api] shutting down", { signal });
  const inboxStopped = inboxMaintenance.stop();
  if (providerCleanupTimer) clearInterval(providerCleanupTimer);
  if (directoryRenewalTimer) clearInterval(directoryRenewalTimer);
  // Waits briefly for running pushes, then releases the leases this replica still holds.
  const messagingPolicySyncStopped = messagingPolicySync?.stop();
  if (audienceRecoveryTimer) clearInterval(audienceRecoveryTimer);
  // Lets the batch in flight commit (each is bounded to a few seconds); no new batch starts.
  const teamSyncBackfillStopped = teamSyncBackfillPass.stop();
  if (connectExpiryTimer) clearInterval(connectExpiryTimer);
  if (connectWakeTimer) clearInterval(connectWakeTimer);
  if (assistantTimer) clearInterval(assistantTimer);
  providerCleanupAbort.abort();
  // SQL is bounded too; never spend the entire shutdown budget waiting for pool acquisition.
  if (providerCleanup) await Promise.race([providerCleanup, delay(600,undefined,{ref:false})]);
  if (workloadPruning) clearInterval(workloadPruning);
  await telemetry.stop();
  await amp.stop();
  await capyCleanup.stop();
  await flowsWorkspaceDeletions?.stop();
  await replicasSync?.stop();
  await eventsShimSweeper?.stop();
  delegationRetention.stop();
  await approvalDecisionNotifier.stop();
  await taskLoop?.stop();
  await mcpOAuthTeardown.stop();
  await launchRetirement.stop();
  await grokRoutines.stop();
  await historyPump?.stop();
  await shepherdReconciler?.stop();
  await chatEventsWorker?.stop();
  await factory.stop();
  identity.stop();
  await Promise.all([httpStopped, tlsStopped, inboxStopped, messagingPolicySyncStopped, teamSyncBackfillStopped, emitStopping(analytics, signal, analyticsConfig.shutdownDeadlineMs)]);
  await inboxMaintenance.close();
  process.exit(0);
}

process.on("SIGINT", () => void shutdown("SIGINT"));
process.on("SIGTERM", () => void shutdown("SIGTERM"));
