import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { nextGroupAcl } from "../src/sessions/group-share.js";

test("the session access error schema names the directory outcomes", () => {
  const spec = readFileSync(new URL("../openapi.yaml", import.meta.url), "utf8");
  const schema = spec.slice(spec.indexOf("SessionAccessError:"), spec.indexOf("DashboardSessionCatalog:"));
  for (const code of ["group_directory_unavailable", "unknown_group", "directory_stale", "directory_unavailable"]) {
    assert.match(schema, new RegExp(code));
  }
  assert.match(schema, /directoryVersion:/);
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