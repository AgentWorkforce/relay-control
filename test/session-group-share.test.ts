import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { parse as parseYaml } from "yaml";
import { renewWorkspaceDirectories } from "../src/sessions/directory-renewal.js";
import { nextGroupAcl } from "../src/sessions/group-share.js";

test("the session access error schema names the directory outcomes", () => {
  const spec = parseYaml(readFileSync(new URL("../openapi.yaml", import.meta.url), "utf8")) as {
    components: { schemas: { SessionAccessError: { properties: { error: { enum: string[] }; directoryVersion: unknown } } } };
  };
  const schema = spec.components.schemas.SessionAccessError;
  assert.deepEqual(schema.properties.error.enum, [
    "invalid_request",
    "unknown_members",
    "not_access_admin",
    "csrf_rejected",
    "forbidden",
    "handoff_not_exchanged",
    "not_found",
    "session_access_not_configured",
    "group_directory_unavailable",
    "unknown_group",
    "conflict",
    "directory_stale",
    "directory_expired",
    "session_access_unavailable",
    "directory_unavailable",
    "session_access_outcome_unknown",
  ]);
  assert.ok(schema.properties.directoryVersion);
});

function directorySnapshot(workspaceId: string, directoryVersion: number) {
  const issuedAt = new Date().toISOString();
  return {
    workspaceId,
    directoryVersion,
    issuedAt,
    validUntil: new Date(Date.now() + 60_000).toISOString(),
    groups: [],
    members: [],
  };
}

test("directory renewal publishes without an access call and fails closed when publication is interrupted", async () => {
  const calls: string[] = [];
  const published = await renewWorkspaceDirectories({
    workspaceIds: ["ws-a", "ws-b"],
    snapshot: async (workspaceId) => {
      calls.push(`snapshot:${workspaceId}`);
      return directorySnapshot(workspaceId, 2);
    },
    publish: async (snapshot) => {
      calls.push(`publish:${snapshot.workspaceId}`);
      if (snapshot.workspaceId === "ws-b") throw new Error("interrupted");
      return { outcome: "ok", groups: [], directoryVersion: snapshot.directoryVersion };
    },
  });
  assert.deepEqual(published, { renewed: ["ws-a"], failed: ["ws-b"] });
  assert.deepEqual(calls.filter((call) => call.startsWith("snapshot:")).sort(), ["snapshot:ws-a", "snapshot:ws-b"]);
  assert.ok(calls.indexOf("snapshot:ws-a") < calls.indexOf("publish:ws-a"));
  assert.ok(calls.indexOf("snapshot:ws-b") < calls.indexOf("publish:ws-b"));

  const dropped = await renewWorkspaceDirectories({
    workspaceIds: ["ws-c"],
    snapshot: async (workspaceId) => directorySnapshot(workspaceId, 3),
    publish: async () => ({ outcome: "unavailable" }),
  });
  assert.deepEqual(dropped, { renewed: [], failed: ["ws-c"] });
});

test("a slow workspace does not hold renewal of a healthy one", async () => {
  let release = () => {};
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  const started = Date.now();
  const result = await renewWorkspaceDirectories({
    workspaceIds: ["ws-slow", "ws-healthy"],
    timeoutMs: 40,
    snapshot: async (workspaceId) => directorySnapshot(workspaceId, 4),
    publish: async (snapshot) => {
      if (snapshot.workspaceId === "ws-slow") await gate;
      return { outcome: "ok", groups: [], directoryVersion: snapshot.directoryVersion };
    },
  });
  const elapsed = Date.now() - started;
  release();
  assert.ok(elapsed < 1_000, `renewal waited ${elapsed}ms on the slow workspace`);
  assert.deepEqual(result, { renewed: ["ws-healthy"], failed: ["ws-slow"] });
});

test("snapshot timeout waits for transaction settlement before freeing its slot", async () => {
  let release = () => {};
  const locked = new Promise<ReturnType<typeof directorySnapshot>>((resolve) => {
    release = () => resolve(directorySnapshot("ws-locked", 4));
  });
  let aborted = false, finished = false, published = false;
  const renewal = renewWorkspaceDirectories({
    workspaceIds: ["ws-locked"], timeoutMs: 20,
    snapshot: async (_id, signal) => {
      signal.addEventListener("abort", () => { aborted = true; });
      return locked;
    },
    publish: async () => {
      published = true;
      return { outcome: "ok", groups: [], directoryVersion: 4 };
    },
  });
  void renewal.then(() => { finished = true; });
  await new Promise(resolve => setTimeout(resolve, 40));
  assert.equal(aborted, true);
  assert.equal(finished, false, "the workspace remains in flight until its snapshot settles");
  release();
  assert.deepEqual(await renewal, { renewed: [], failed: ["ws-locked"] });
  assert.equal(published, false);
});

test("a group share changes one gid and leaves an exact read in place", () => {
  const current = [{ gid: 12, perm: "r" as const }, { gid: 1_000_000, perm: "rw" as const }, { gid: 1_000_000, perm: "r" as const }];
  const collapsed = nextGroupAcl(current, 1_000_000, "grant");
  assert.equal("changed" in collapsed && collapsed.changed, true);
  if ("acl" in collapsed) assert.deepEqual(collapsed.acl, [{ gid: 12, perm: "r" }, { gid: 1_000_000, perm: "r" }]);

  const same = nextGroupAcl([{ gid: 12, perm: "r" }, { gid: 1_000_000, perm: "r" }], 1_000_000, "grant");
  assert.deepEqual(same, { changed: false, acl: [{ gid: 12, perm: "r" }, { gid: 1_000_000, perm: "r" }] });

  const removed = nextGroupAcl([{ gid: 12, perm: "r" }, { gid: 1_000_000, perm: "r" }], 1_000_000, "revoke");
  assert.deepEqual(removed, { changed: true, acl: [{ gid: 12, perm: "r" }] });
  const absent = nextGroupAcl([{ gid: 12, perm: "r" }], 1_000_000, "revoke");
  assert.deepEqual(absent, { changed: false, acl: [{ gid: 12, perm: "r" }] });

  const full = Array.from({ length: 64 }, (_, gid) => ({ gid, perm: "r" as const }));
  const refused = nextGroupAcl(full, 1_000_000, "grant");
  assert.equal("outcome" in refused && refused.outcome, "invalid_request");
});
