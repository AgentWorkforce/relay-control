import { createPrivateKey } from "node:crypto";
import { readFileSync } from "node:fs";
import { z } from "zod";
import { GithubAppTokenError, mintGithubInstallationToken, type GithubAppConfig } from "../admin/github-app.js";
import type { TaskGithub } from "../mcp/relay-task-github.js";
import type { ShepherdBinding } from "./bindings.js";

type Repo = Pick<ShepherdBinding, "workspaceId" | "repoId" | "repo">;
const optionalRead = z.enum(["actions", "deployments"]);
type OptionalRead = z.infer<typeof optionalRead>;
export type ShepherdReadApp = GithubAppConfig & {
  installationId: string;
  allowlist: readonly Repo[];
  optionalReads: readonly OptionalRead[];
};
export type ShepherdGithub = (scope: Repo, deadline?: AbortSignal) => TaskGithub & { allowed: boolean; optionalReads: readonly OptionalRead[] };
const prefix = "SELFHOST_SHEPHERD_GITHUB_APP_";
const settings = new Set(["ID", "INSTALLATION_ID", "PRIVATE_KEY_FILE", "ALLOWLIST", "OPTIONAL_READS"]);
const numericId = /^[1-9]\d{0,19}$/;
const allowlist = z.array(z.strictObject({
  workspaceId: z.string().uuid(),
  repoId: z.string().regex(numericId).refine(value => Number.isSafeInteger(Number(value))),
  repo: z.string().min(1),
})).min(1).max(100);

function matches(a: Repo, b: Repo) {
  return a.workspaceId === b.workspaceId && a.repoId === b.repoId && a.repo === b.repo;
}

/** A partial configuration must never silently select the workspace credential. */
export function loadShepherdReadApp(
  env: Record<string, string | undefined>, bindings: readonly Repo[] = [],
): ShepherdReadApp | null {
  const fields = Object.keys(env).filter(k => k.startsWith(prefix) && env[k] !== undefined);
  if (!fields.length) return null;
  try {
    const appId = env[prefix + "ID"]?.trim();
    const installationId = env[prefix + "INSTALLATION_ID"]?.trim();
    const file = env[prefix + "PRIVATE_KEY_FILE"]?.trim();
    const extra = env[prefix + "OPTIONAL_READS"]?.trim();
    const optionalReads = extra ? extra.split(",").map(v => optionalRead.parse(v.trim())) : [];
    if (new Set(optionalReads).size !== optionalReads.length) throw Error();
    if (fields.some(key => !settings.has(key.slice(prefix.length))) || !appId || !numericId.test(appId)
      || !installationId || !numericId.test(installationId)
      || !file || !env[prefix + "ALLOWLIST"]) throw Error();
    const rows = allowlist.parse(JSON.parse(env[prefix + "ALLOWLIST"]!));
    if (rows.some((row, index) => !bindings.some(pin => matches(row, pin))
      || rows.slice(0, index).some(prior => matches(row, prior)))) throw Error();
    const privateKey = createPrivateKey(readFileSync(file));
    if (privateKey.asymmetricKeyType !== "rsa" || (privateKey.asymmetricKeyDetails?.modulusLength ?? 0) < 2048) throw Error();
    return { appId, privateKey, installationId, allowlist: rows, optionalReads };
  } catch {
    // Neither filenames, key material, IDs nor untrusted JSON belong in logs.
    throw new Error(prefix + " requires ID, INSTALLATION_ID, PRIVATE_KEY_FILE (RSA 2048+) and ALLOWLIST matching pinned shepherds. OPTIONAL_READS accepts actions,deployments");
  }
}

/** Construct only for the Events tool and its reconciler. A denial throws:
 * returning null would instead authorize an anonymous public GitHub request. */
export function shepherdGithub(app: ShepherdReadApp, fetchImpl: typeof fetch): ShepherdGithub {
  return (scope, deadline) => ({
    fetchImpl,
    allowed: app.allowlist.some(row => matches(row, scope)),
    optionalReads: app.optionalReads,
    token: async workspaceId => {
      if (workspaceId !== scope.workspaceId || !app.allowlist.some(row => matches(row, scope))) {
        throw new GithubAppTokenError("shepherd_repo_denied", 403);
      }
      // The wake budget includes both mint and scope verification. A rejected
      // token still needs its independently bounded upstream cleanup.
      const minted = await mintGithubInstallationToken(app, app.installationId, (url, init) => {
        if (!deadline || init.method === "DELETE") return fetchImpl(url, init);
        deadline.throwIfAborted();
        const signal = init.signal ? AbortSignal.any([deadline, init.signal]) : deadline;
        return fetchImpl(url, { ...init, signal });
      }, {
        repositoryId: Number(scope.repoId), readOnly: true, optionalReads: app.optionalReads,
      });
      return minted.accessToken;
    },
  });
}
