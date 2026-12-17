import assert from "node:assert/strict";
import test from "node:test";
import { PUBLIC_PERSON_LABEL, publicDisplayName } from "../src/public-display-name.js";

test("public names never reveal email-derived or hidden account labels", () => {
  const email = "alex@example.test";
  for (const name of ["alex@example.test", "Alex", "Ａｌｅｘ", "Alex\nPrivate", "Alex\u200bPrivate",
    "Alex\u202ePrivate", "Alex\u00a0Private", "x".repeat(61), "   "]) {
    assert.equal(publicDisplayName(name, email), PUBLIC_PERSON_LABEL, JSON.stringify(name));
  }
  assert.equal(publicDisplayName(null, email), PUBLIC_PERSON_LABEL);
  assert.equal(publicDisplayName("Public Host", null), PUBLIC_PERSON_LABEL);
  assert.equal(publicDisplayName("Public Host", "not-an-email"), PUBLIC_PERSON_LABEL);
  assert.equal(publicDisplayName(`My rc_own_${"x".repeat(43)}`, email), PUBLIC_PERSON_LABEL);
  assert.equal(publicDisplayName(" Public Host ", email), "Public Host");
  assert.equal(publicDisplayName("P".repeat(60), email), "P".repeat(60));
});
