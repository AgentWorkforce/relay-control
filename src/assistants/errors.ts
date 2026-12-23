/** A refusal with a stable public code. */
export class AssistantHostError extends Error {
  constructor(readonly status: number, readonly code: string) { super(code); }
}
