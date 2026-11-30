/**
 * approve_relay_device caps, dependency-free so the MCP catalog can report
 * them without importing the database layer (as Cloud's
 * lib/auth/device-approval-limits.ts).
 */
export const WEB_SESSION_APPROVALS_PER_WINDOW = 3;
export const PERSON_APPROVALS_PER_WINDOW = 5;
