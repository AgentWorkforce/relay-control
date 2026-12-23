import assert from "node:assert/strict";
import test, { type TestContext } from "node:test";
import type { SelfhostConfig } from "../src/config.js";
import {
  accessViaDashboardReader, forgetHistoryTokens, openWorkspaceStream, postWorkspaceHistory, readWorkspaceHistory,
  type HistoryIdentity,
} from "../src/sessions/history.js";

const READ_ORIGIN = "http://read-api.test";
const MINT_PATH = "/internal/v1/session-read/sessions";
const identity: HistoryIdentity = {
  userId: "user-1", organizationId: "org-1", workspaceId: "ws-1", role: "owner",
  callerToken: "synthetic-caller-token", readerKind: "browser",
};

function configWith(sessionReadTimeoutMs?: number): SelfhostConfig {
  return {
    relayhistoryUrl: READ_ORIGIN,
    sessionReadApi: { url: READ_ORIGIN, publicUrl: "https://read.example.test", secret: "s".repeat(40) },
    ...(sessionReadTimeoutMs === undefined ? {} : { sessionReadTimeoutMs }),
  } as SelfhostConfig;
}

function mintReply(): Response {
  const now = Date.now();
  return Response.json({
    sessionId: "read-session-1", userId: identity.userId, orgId: identity.organizationId,
    workspaceId: identity.workspaceId, audience: "https://read.example.test", scopes: ["rth:read"],
    accessToken: `rth_at_read_${"a".repeat(43)}`, accessTokenExpiresAt: new Date(now + 600_000).toISOString(),
    refreshToken: `rth_rt_read_${"r".repeat(43)}`, refreshTokenExpiresAt: new Date(now + 3_600_000).toISOString(),
    tokenType: "Bearer",
  });
}

/** Records the deadline each outbound request was given, by path. */
function recordDeadlines(t: TestContext, reply: (path: string) => Response) {
  const original = AbortSignal.timeout;
  const pending: number[] = [];
  const byPath: Array<[string, number | undefined]> = [];
  t.mock.method(AbortSignal, "timeout", (ms: number) => { pending.push(ms); return original(ms); });
  t.mock.method(globalThis, "fetch", async (input: string | URL | Request, _init?: RequestInit) => {
    const path = new URL(String(input instanceof Request ? input.url : input)).pathname;
    byPath.push([path, pending.pop()]);
    pending.length = 0;
    return reply(path);
  });
  return byPath;
}

const attested = (body: unknown) => Response.json(body, { headers: { "x-relayhistory-workspace-id": identity.workspaceId } });

test("session reads use the configured deadline; the token mint keeps its own", async (t) => {
  const config = configWith(50_000);
  t.after(() => forgetHistoryTokens(config));
  const seen = recordDeadlines(t, (path) => path === MINT_PATH ? mintReply() : attested({ events: [] }));
  const read = await readWorkspaceHistory(config, identity, "/v1/events", new URLSearchParams({ session: "s-1" }));
  assert.equal(read.status, "ok");
  assert.deepEqual(seen, [[MINT_PATH, 10_000], ["/v1/events", 50_000]]);
});

test("session reads keep the 15 s deadline when the setting is absent", async (t) => {
  const config = configWith();
  t.after(() => forgetHistoryTokens(config));
  const seen = recordDeadlines(t, (path) => path === MINT_PATH ? mintReply() : attested({ turns: [] }));
  await readWorkspaceHistory(config, identity, "/v1/sessions/s-1/turns", new URLSearchParams());
  assert.deepEqual(seen.at(-1), ["/v1/sessions/s-1/turns", 15_000]);
});

test("POST reads use the configured deadline unless the caller names one", async (t) => {
  const config = configWith(50_000);
  t.after(() => forgetHistoryTokens(config));
  const seen = recordDeadlines(t, (path) => path === MINT_PATH ? mintReply() : attested({ sessions: [] }));
  await postWorkspaceHistory(config, identity, "/v1/sessions/visibility", { sessions: ["s-1"] });
  await postWorkspaceHistory(config, identity, "/v1/sessions/visibility", { sessions: ["s-1"] }, { timeoutMs: 4_000 });
  assert.deepEqual(seen.filter(([path]) => path !== MINT_PATH), [
    ["/v1/sessions/visibility", 50_000],
    ["/v1/sessions/visibility", 4_000],
  ]);
});

test("session access calls use the configured deadline", async (t) => {
  const config = configWith(50_000);
  t.after(() => forgetHistoryTokens(config));
  const seen = recordDeadlines(t, (path) => path === MINT_PATH ? mintReply() : Response.json({ audience: "private" }));
  const reply = await accessViaDashboardReader(config, identity, { method: "GET", path: "/v1/sessions/s-1/access" });
  assert.equal(reply.kind, "response");
  assert.deepEqual(seen.at(-1), ["/v1/sessions/s-1/access", 50_000]);
});

test("the live stream does not use the session read deadline", async (t) => {
  const config = configWith(50_000);
  t.after(() => forgetHistoryTokens(config));
  const seen = recordDeadlines(t, (path) => path === MINT_PATH
    ? mintReply()
    : new Response("", { status: 200, headers: { "content-type": "text/event-stream", "x-relayhistory-workspace-id": identity.workspaceId } }));
  const controller = new AbortController();
  t.after(() => controller.abort());
  await openWorkspaceStream(config, identity, "/v1/sessions/s-1/live", new URLSearchParams(), controller.signal).catch(() => undefined);
  assert.ok(seen.some(([path]) => path === "/v1/sessions/s-1/live"));
  assert.ok(!seen.some(([path, ms]) => path === "/v1/sessions/s-1/live" && ms === 50_000));
});
