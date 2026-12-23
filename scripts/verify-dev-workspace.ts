/** Read-only HTTP seam check; the separate Engine owner supplies its private fixture. */
import { pathToFileURL } from "node:url";
import { readPrivateDevJson } from "./dev-control-config.js";

interface WorkspaceProof {
  controlOrigin: string;
  engineOrigin: string;
  engineWorkspaceId: string;
  engineWorkspaceKey: string;
  controlBootstrapToken: string;
  organizationId: string;
  controlWorkspaceId: string;
}
const fields = ["controlOrigin", "engineOrigin", "engineWorkspaceId", "engineWorkspaceKey", "controlBootstrapToken", "organizationId", "controlWorkspaceId"] as const;

function loopback(value: string): string {
  let url: URL;
  try { url = new URL(value); } catch { throw new Error("Proof origins must be bare loopback HTTP origins"); }
  if (url.protocol !== "http:" || !["localhost", "127.0.0.1", "[::1]"].includes(url.hostname) ||
      url.username || url.password || url.pathname !== "/" || url.search || url.hash) {
    throw new Error("Proof origins must be bare loopback HTTP origins");
  }
  return url.origin;
}

export function readWorkspaceProof(file: string): WorkspaceProof {
  const value = readPrivateDevJson(file, "DEV_WORKSPACE_PROOF_FILE");
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Proof configuration must be a complete object");
  const row = value as Record<string, unknown>;
  if (Object.keys(row).some(key => !fields.includes(key as typeof fields[number])) ||
      fields.some(key => typeof row[key] !== "string" || !(row[key] as string).trim())) {
    throw new Error("Proof configuration requires every documented field and no extra fields");
  }
  const config = row as unknown as WorkspaceProof;
  return { ...config, controlOrigin: loopback(config.controlOrigin), engineOrigin: loopback(config.engineOrigin) };
}

export async function verifyWorkspaceProof(config: WorkspaceProof) {
  // Revalidate the destinations even for direct callers. Never follow a redirect
  // with the Engine key or Control bearer, or switch to fixture defaults.
  const engine = loopback(config.engineOrigin), control = loopback(config.controlOrigin);
  async function get(origin: string, path: string, token: string, service: string): Promise<Record<string, unknown>> {
    let response: Response;
    try { response = await fetch(origin + path, { headers: { Authorization: `Bearer ${token}` }, redirect: "manual", signal: AbortSignal.timeout(5000) }); }
    catch { throw new Error(`${service} proof request failed`); }
    if (response.status !== 200) throw new Error(`${service} proof request returned HTTP ${response.status}`);
    try {
      const body: unknown = await response.json();
      if (!body || typeof body !== "object" || Array.isArray(body)) throw new Error("invalid shape");
      return body as Record<string, unknown>;
    } catch { throw new Error(`${service} proof response was not a JSON object`); }
  }
  const actual = await get(engine, "/v1/workspace", config.engineWorkspaceKey, "Engine");
  const data = actual.data as Record<string, unknown> | undefined;
  if (data?.id !== config.engineWorkspaceId) throw new Error("Engine-issued key and workspace ID do not match");
  const linked = await get(control, `/api/v1/organizations/${encodeURIComponent(config.organizationId)}/workspaces`, config.controlBootstrapToken, "Control");
  if (!Array.isArray(linked.workspaces) || !linked.workspaces.some((row: Record<string, unknown>) =>
    row.id === config.controlWorkspaceId && row.relaycastWorkspaceId === config.engineWorkspaceId)) {
    throw new Error("Control workspace does not match the Engine-issued workspace");
  }
  return { engine_workspace_binding: "verified", control_workspace_binding: "verified", native_proof: false, device_proof: false } as const;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    if (!process.env.DEV_WORKSPACE_PROOF_FILE) throw new Error("DEV_WORKSPACE_PROOF_FILE is required");
    console.log(JSON.stringify(await verifyWorkspaceProof(readWorkspaceProof(process.env.DEV_WORKSPACE_PROOF_FILE))));
  } catch (error) {
    console.error(error instanceof Error ? error.message : "Workspace proof failed");
    process.exitCode = 1;
  }
}
