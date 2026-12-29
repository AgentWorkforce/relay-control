// Fixed vocabulary only. Even error names, identifiers, hashed session IDs
// and request-derived labels are deliberately excluded from these records.
const reasons = [
  "callback_attempt", "callback_accepted", "callback_refused", "callback_error",
  "read_request", "read_no_session", "read_named_session", "read_primary_session", "read_fresh_session", "read_claimed_session",
  "read_secondary_session", "reply_secondary_session",
  "read_invalid", "read_unavailable", "read_error", "read_success",
  "reply_no_session", "reply_primary_session", "reply_unclaimed_session", "reply_claimed_session",
  "reply_invalid", "reply_unavailable", "reply_refused", "reply_error", "reply_success",
  "triage_request", "triage_no_session", "triage_invalid", "triage_unavailable", "triage_error", "triage_recorded",
  "route_protocol_error", "route_error",
] as const;

export function wakeDiagnostic(reason: typeof reasons[number]) {
  try {
    if (reasons.includes(reason)) console.info("[shepherd-wake] " + reason);
  } catch {
    // A logging failure must never affect claim, send, or retry semantics.
  }
}
