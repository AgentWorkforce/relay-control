import assert from "node:assert/strict";
import { test } from "node:test";
import {
  issueSlashyTrustToken, SLASHY_TRUST_TOKEN_TTL_SECONDS, slashyTrustKey, verifySlashyTrustToken, verifySlashyTrustTokenWithKeys,
} from "../src/mcp/slashy-trust.js";
import {
  clearedSlashyTrust, isSlashyTrustApproval, newStoredSlashyTrust, readPendingSlashyTrust, readSlashyTrust, SLASHY_TRUST_RENEW_AFTER_MS,
  SLASHY_TRUST_TTL_MS, slashyTrustQuestion, slashyTrustRenewal,
} from "../src/mcp/slashy-trust-store.js";

const key = slashyTrustKey(Buffer.alloc(32, 7));
const binding = { grantId: "grant-1", workspaceId: "ws-1", userId: "user-1" };
const NOW = Date.UTC(2026, 10, 27, 12, 0, 0);

test("a Slashy trust token round-trips its agent ids for the connection it was issued to", () => {
  const { token, expiresAt } = issueSlashyTrustToken(key, binding, ["42", "7", "42"], NOW);
  assert.match(token, /^srt1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/);
  assert.equal(expiresAt, new Date(NOW + SLASHY_TRUST_TOKEN_TTL_SECONDS * 1000).toISOString());
  const verdict = verifySlashyTrustToken(key, token, binding, NOW + 1000);
  assert.equal(verdict.status, "ok");
  assert.deepEqual(verdict.status === "ok" ? [...verdict.agentIds].sort() : [], ["42", "7"]);
});

test("an edited payload, a swapped signature or another key is invalid", () => {
  const { token } = issueSlashyTrustToken(key, binding, ["42"], NOW);
  const [prefix, payload, signature] = token.split(".");
  const forged = JSON.parse(Buffer.from(payload!, "base64url").toString("utf8"));
  forged.a = ["42", "666"];
  assert.deepEqual(verifySlashyTrustToken(key, `${prefix}.${Buffer.from(JSON.stringify(forged)).toString("base64url")}.${signature}`, binding, NOW), { status: "invalid" });
  const other = issueSlashyTrustToken(key, binding, ["666"], NOW).token.split(".")[2];
  assert.deepEqual(verifySlashyTrustToken(key, `${prefix}.${payload}.${other}`, binding, NOW), { status: "invalid" });
  const foreign = issueSlashyTrustToken(slashyTrustKey(Buffer.alloc(32, 9)), binding, ["42"], NOW).token;
  assert.deepEqual(verifySlashyTrustToken(key, foreign, binding, NOW), { status: "invalid" });
});

test("a token for another connection, an expired token and junk widen nothing", () => {
  const { token } = issueSlashyTrustToken(key, binding, ["42"], NOW);
  assert.deepEqual(verifySlashyTrustToken(key, token, { ...binding, grantId: "grant-2" }, NOW), { status: "other_connection" });
  assert.deepEqual(verifySlashyTrustToken(key, token, { ...binding, userId: "user-2" }, NOW), { status: "other_connection" });
  assert.deepEqual(verifySlashyTrustToken(key, token, binding, NOW + SLASHY_TRUST_TOKEN_TTL_SECONDS * 1000), { status: "expired" });
  for (const junk of [undefined, 42, "", "srt1..", "srt2.abc.def", `${token}x`]) {
    assert.deepEqual(verifySlashyTrustToken(key, junk, binding, NOW), { status: "invalid" });
  }
});

test("a token verifies against the keyring's previous key, and a key it never had stays invalid", () => {
  const active = slashyTrustKey(Buffer.alloc(32, 1)), previous = slashyTrustKey(Buffer.alloc(32, 2));
  const { token } = issueSlashyTrustToken(previous, binding, ["42"], NOW);
  assert.equal(verifySlashyTrustToken(active, token, binding, NOW).status, "invalid");
  const verdict = verifySlashyTrustTokenWithKeys([active, previous], token, binding, NOW);
  assert.equal(verdict.status, "ok");
  assert.deepEqual(verdict.status === "ok" ? [...verdict.agentIds] : [], ["42"]);
  // The first key whose signature matches decides: an expired token is expired, not retried as invalid.
  assert.equal(verifySlashyTrustTokenWithKeys([active, previous], token, binding, NOW + 31 * 24 * 3600 * 1000).status, "expired");
  assert.equal(verifySlashyTrustTokenWithKeys([active, previous], token, { ...binding, grantId: "other" }, NOW).status, "other_connection");
  assert.equal(verifySlashyTrustTokenWithKeys([active], token, binding, NOW).status, "invalid");
  assert.equal(verifySlashyTrustTokenWithKeys([], token, binding, NOW).status, "invalid");
});

test("stored Slashy trust reads as active, lapsed, malformed or none, and renews at most daily", () => {
  const stored = newStoredSlashyTrust([{ id: "b", name: "beta" }, { id: "a", name: "alpha" }, { id: "a", name: "alpha" }], NOW);
  assert.deepEqual(stored.agents, [{ id: "a", name: "alpha" }, { id: "b", name: "beta" }]);
  assert.equal(Date.parse(stored.expiresAt) - NOW, SLASHY_TRUST_TTL_MS);
  const active = readSlashyTrust(stored, NOW);
  assert.equal(active.status, "active");
  const lapsed = readSlashyTrust(stored, NOW + SLASHY_TRUST_TTL_MS);
  assert.equal(lapsed.status, "lapsed");
  assert.ok(lapsed.status === "lapsed" && lapsed.trust.agentIds.size === 2, "a lapsed list still reads as the owner's decision");
  assert.equal(readSlashyTrust(null).status, "none");
  for (const bad of [{ v: 2 }, "x", { ...stored, agents: [{ id: "", name: "x" }] }, { ...stored, expiresAt: "never" },
    { ...stored, approvedAt: "" }, { ...stored, approvedAt: "yesterday" }, { ...stored, changedAt: "soon" }]) {
    assert.equal(readSlashyTrust(bad, NOW).status, "malformed", JSON.stringify(bad));
  }
  const cleared = readSlashyTrust(clearedSlashyTrust(NOW), NOW);
  assert.ok(cleared.status === "active" && cleared.trust.agentIds.size === 0);
  const trust = active.status === "active" ? active.trust : null;
  assert.ok(trust);
  const later = NOW + 2 * SLASHY_TRUST_RENEW_AFTER_MS;
  const renewed = slashyTrustRenewal(trust, later);
  assert.equal(renewed, new Date(later + SLASHY_TRUST_TTL_MS + SLASHY_TRUST_RENEW_AFTER_MS).toISOString());
  // Renewed within the last day: no further write.
  assert.equal(slashyTrustRenewal({ ...trust, expiresAt: renewed! }, later + 60 * 60 * 1000), null);
});

test("a pending Slashy trust request reads back only when well formed, and only APPROVE approves", () => {
  const pending = { v: 1, questionId: "huq_abcdefgh", requesterAgentId: "a1", agents: [{ id: "42", name: "helper" }],
    requestedAt: new Date(NOW).toISOString(), expiresAt: null };
  assert.deepEqual(readPendingSlashyTrust(pending), pending);
  for (const bad of [null, {}, { ...pending, agents: [] }, { ...pending, requestedAt: "x" }, { ...pending, questionId: "" }]) {
    assert.equal(readPendingSlashyTrust(bad), null, JSON.stringify(bad));
  }
  for (const yes of ["APPROVE", " approve ", "Approve"]) assert.equal(isSlashyTrustApproval(yes), true, yes);
  for (const no of [null, "", "yes", "approved", "APPROVE please", "no"]) assert.equal(isSlashyTrustApproval(no), false, String(no));
  const text = slashyTrustQuestion("slashy-agent", [{ id: "42", name: "helper" }], ["old"]);
  assert.match(text, /Slashy \(slashy-agent\) asks to let this agent/);
  assert.match(text, /@helper \(id 42\)/);
  assert.match(text, /stops trusting @old/);
});
