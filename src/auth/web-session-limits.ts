/**
 * approve_relay_device caps, dependency-free so the MCP catalog can report
 * them without importing the database layer (as Cloud's
 * lib/auth/device-approval-limits.ts).
 */
// Per web session the tool approves once per person (the signed-in check);
// there is deliberately no count of all approvals per session, since session
// ids are public and other people's approvals would let an outsider exhaust it
// (Cloud #6902, third review).
export const PERSON_APPROVALS_PER_WINDOW = 5;
