import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { approvalFromProof, approvalAttachment } from "../src/delegation/private-evidence.js";

test("the product evidence contract rejects unknown or malformed claims", () => {
  const fixtures = JSON.parse(readFileSync(new URL("./fixtures/owner-approval-evidence.json", import.meta.url), "utf8"));
  for (const { label, valid, private_evidence } of fixtures) {
    const proof = { owner_approval: null, created_at: "2026-11-23T07:50:00Z", updated_at: null, private_evidence };
    const result = approvalFromProof(proof);
    assert.equal(result.success, valid, label);
    if (result.success) {
      const sent = approvalAttachment({ ownerApproval: result.data, approvalTransport: "private_evidence" });
      assert.deepEqual(JSON.parse(JSON.stringify(sent)), { private_evidence });
      assert.equal(approvalFromProof({ ...proof, updated_at: undefined }).success, false);
      assert.equal(approvalFromProof({ ...proof, created_at: null }).success, false);
    }
  }
});
