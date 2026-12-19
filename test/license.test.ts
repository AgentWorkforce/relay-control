import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { test } from "node:test";
import { licenseWarnings } from "../src/license.js";

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const expiry = 2_000_000_000;
const claims = { org: "example", seats: 2, features: ["sso"], expiry };
function issue(overrides: object = {}) {
  const payload = Buffer.from(JSON.stringify({ ...claims, ...overrides })).toString("base64url");
  return payload + "." + sign(null, Buffer.from(payload), privateKey).toString("base64url");
}
const deployment = { org: claims.org, token: issue(), activeHumanIds: ["a", "a", "b"] };

test("unconfigured is inert and a valid license counts each human once", () => {
  assert.deepEqual(licenseWarnings({ ...deployment, token: undefined }), []);
  assert.deepEqual(licenseWarnings(deployment, expiry - 1, publicKey), []);
});

test("checks issuer, payload integrity, organization and claim types", () => {
  assert.deepEqual(licenseWarnings(deployment, expiry - 1), ["invalid"]);
  const tampered = issue({ seats: 99 }).split(".")[0] + "." + deployment.token.split(".")[1];
  for (const token of [tampered, "bad", issue({ org: "other" }), issue({ seats: -1 }),
    issue({ features: [1] }), issue({ expiry: "tomorrow" })]) {
    assert.deepEqual(licenseWarnings({ ...deployment, token }, expiry - 1, publicKey), ["invalid"]);
  }
});

test("expiry starts grace, which ends exactly 30 days later", () => {
  const end = expiry + 30 * 86400;
  assert.deepEqual(licenseWarnings(deployment, expiry, publicKey), ["grace"]);
  assert.deepEqual(licenseWarnings(deployment, end - 1, publicKey), ["grace"]);
  assert.deepEqual(licenseWarnings(deployment, end, publicKey), ["expired"]);
});

test("over-cap is advisory and independent of expiry", () => {
  const over = { ...deployment, activeHumanIds: ["a", "b", "c"] };
  assert.deepEqual(licenseWarnings(over, expiry - 1, publicKey), ["over-cap"]);
  assert.deepEqual(licenseWarnings(over, expiry, publicKey), ["grace", "over-cap"]);
});
