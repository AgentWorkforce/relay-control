import { createHash } from "node:crypto";

/** One redaction list for all capability-bearing paths used by logs, audit and telemetry. */
export function safeRequestPath(pathname: string): string {
  return pathname
    .replace(/^\/cloud\/shared\/[^/]+(?=\/|$)/, "/cloud/shared/[redacted]")
    .replace(/^\/(cloud\/)?connect\/[^/]+(?=\/|$)/, "/$1connect/[redacted]")
    .replace(/^\/((?:cloud\/)?api\/v1\/connect\/saved)\/[^/]+(?=\/|$)/, "/$1/[redacted]")
    .replace(/^\/((?:cloud\/)?api\/v1\/connect\/rooms)\/[^/]+(?=\/|$)/, "/$1/[redacted]");
}

/** Safe pathname for logging, audit and telemetry. Never includes a query string. */
export function safeRequestTarget(target: string | undefined, baseUrl: string): string {
  let pathname: string;
  try {
    pathname = new URL(target ?? "/", baseUrl).pathname;
  } catch {
    return "[invalid request target]";
  }
  return safeRequestPath(pathname);
}

/** Error messages from a capability URL may themselves contain its token. */
export function safeRequestError(error: unknown, safeTarget: string): unknown {
  if (!safeTarget.includes("/[redacted]") && safeTarget !== "[invalid request target]") return error;
  const sanitized = new Error("Sensitive route failed");
  sanitized.name = "Error";
  return sanitized;
}

/** Stable rate-limit key without persisting a bearer-capability path segment. */
export function capabilityRateLimitKey(kind: string, token: string): string {
  return `${kind}:${createHash("sha256").update(token).digest("hex")}`;
}
