import { ownerApprovalSchema } from "./scope.js";

const KIND = "agentrelay.owner_approval";
const VERSION = 1;

type DeliveryProof = {
  owner_approval: unknown;
  private_evidence?: unknown;
  created_at: string | null;
  updated_at?: unknown;
};

/**
 * Decode only the recipient's server proof. An evidence kind or a delivery
 * flag is untrusted. The caller must still check the sender, membership,
 * live grant, scope, expiry and redemption as it does for a legacy claim.
 */
export function approvalFromProof(proof: DeliveryProof) {
  const value = proof.private_evidence;
  if (value === undefined) return ownerApprovalSchema.safeParse(proof.owner_approval);
  const invalid = () => ownerApprovalSchema.safeParse(null);
  // Reject mixed claims, edits, missing server timestamps and redactions.
  if (proof.owner_approval !== null || proof.updated_at !== null || !proof.created_at ||
      !Number.isFinite(Date.parse(proof.created_at)) || !value || typeof value !== "object" || Array.isArray(value)) {
    return invalid();
  }
  const envelope = value as Record<string, unknown>;
  const { kind, version, payload, excerpt } = envelope;
  if (kind !== KIND || version !== VERSION || !payload || typeof payload !== "object" || Array.isArray(payload) ||
      Object.keys(envelope).some(key => !["kind", "version", "payload", "excerpt"].includes(key)) ||
      (excerpt !== undefined && typeof excerpt !== "string") || "quote" in payload || "quote_redacted_at" in payload) {
    return invalid();
  }
  return ownerApprovalSchema.safeParse({ ...payload, ...(excerpt === undefined ? {} : { quote: excerpt }) });
}

/**
 * Keep quotes out of the immutable payload. Opt in only for known compatible
 * recipients and pin this choice for retries. Never resend on a plain route.
 */
export function approvalAttachment(input: {
  ownerApproval?: Record<string, unknown>;
  approvalTransport?: "private_evidence";
}) {
  if (input.approvalTransport === undefined) return input.ownerApproval ? { owner_approval: input.ownerApproval } : {};
  const parsed = ownerApprovalSchema.safeParse(input.ownerApproval);
  if (!parsed.success || input.approvalTransport !== "private_evidence") throw new TypeError("Invalid owner approval evidence");
  const { quote, ...payload } = parsed.data;
  const evidence = { kind: KIND, version: VERSION, payload, ...(quote == null ? {} : { excerpt: quote }) };
  if (new TextEncoder().encode(JSON.stringify(evidence)).length > 32768) throw new TypeError("Owner approval evidence is too large");
  return { private_evidence: evidence };
}
