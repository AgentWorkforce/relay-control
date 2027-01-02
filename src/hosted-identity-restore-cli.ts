#!/usr/bin/env node
/** Operator entrypoint. Default is SELECT-only preview.
 *
 * Run the reviewed TypeScript source, never ignored build output.
 * Production execution requires the
 * operator to verify/redeem the owner's exact restore approval in Relay first.
 * --approval-link records that prerequisite; a URL is not authorization.
 * Never print the private manifest, tokens, connection material or raw errors.
 */
import { constants } from "node:fs";
import { open } from "node:fs/promises";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, isAbsolute, resolve } from "node:path";
import { defaultHostedIdentityRestorer, HostedRestoreError, hostedRestoreScopeSchema, type HostedRestorePlan } from "./mcp/hosted-identity-restore.js";
import { loadDatabaseUrl, loadEncryptionKeyring, serviceUrl } from "./config.js";
import { PostgresDatabase } from "./database.js";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
let database: PostgresDatabase | undefined;
function fail(code: string): never { throw new HostedRestoreError(code); }
async function privateJson(path: string | undefined): Promise<unknown> {
  if (!path || !isAbsolute(path)) fail("private_file_required");
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = await file.stat();
    if (!stat.isFile() || (stat.mode & 0o777) !== 0o600 || stat.uid !== process.getuid?.() || stat.size > 256_000) fail("private_file_required");
    return JSON.parse(await file.readFile("utf8"));
  } finally { await file.close(); }
}
async function writePrivateJson(path: string | undefined, value: unknown) {
  if (!path || !isAbsolute(path)) fail("private_output_required");
  const file = await open(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try { await file.writeFile(JSON.stringify(value, null, 2) + "\n"); await file.sync(); }
  finally { await file.close(); }
}
function executionReference(args: Map<string, string>) {
  // Ignored dist output cannot prove which reviewed source is executing.
  if (fileURLToPath(import.meta.url) !== resolve(root, "src/hosted-identity-restore-cli.ts")) fail("reviewed_source_required");
  let link: URL;
  try { link = new URL(args.get("--approval-link") ?? "invalid"); } catch { fail("approval_reference_required"); }
  if (link.protocol !== "https:" || link.username || link.password || link.search || link.hash) fail("approval_reference_required");
  const head = args.get("--approved-head");
  if (!head || !/^[a-f0-9]{40}$/.test(head)) fail("approved_head_required");
  const git = (command: string[]) => execFileSync("git", command, { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
  if (git(["rev-parse", "HEAD"]) !== head || git(["status", "--porcelain"])) fail("approved_tree_changed");
  return { approvalLink: link.href, head };
}

async function main(argv: string[]) {
  const mode = argv[0] ?? "help";
  if (mode === "help" || mode === "--help") {
    process.stdout.write("npm run hosted-identity-restore -- plan --manifest /private/scope.json --out /private/plan.json\n"
      + "npm run hosted-identity-restore -- status --operation UUID\n"
      + "npm run hosted-identity-restore -- apply|cancel --plan /private/plan.json --approval-link HTTPS_URL --approved-head SHA --out /private/result.json\n");
    return;
  }
  if (!["plan", "status", "apply", "cancel"].includes(mode)) fail("unknown_mode");
  const args = new Map<string, string>();
  const known = new Set(["--manifest", "--out", "--operation", "--plan", "--approval-link", "--approved-head"]);
  for (let index = 1; index < argv.length; index += 2) {
    const flag = argv[index], value = argv[index + 1];
    if (!flag || !known.has(flag) || !value || value.startsWith("--") || args.has(flag)) fail("invalid_arguments");
    args.set(flag, value);
  }
  const approval = mode === "apply" || mode === "cancel" ? executionReference(args) : undefined;
  database = new PostgresDatabase(loadDatabaseUrl(process.env));
  const restorer = defaultHostedIdentityRestorer(database, loadEncryptionKeyring(process.env), serviceUrl(process.env, "RELAYCAST_URL"));
  if (mode === "plan") {
    const plan = await restorer.plan(hostedRestoreScopeSchema.parse(await privateJson(args.get("--manifest"))));
    await writePrivateJson(args.get("--out"), plan);
    process.stdout.write(JSON.stringify({ operationId: plan.scope.operationId, manifestDigest: plan.manifestDigest, dryRun: true, identities: 3 }) + "\n");
  } else if (mode === "status") {
    process.stdout.write(JSON.stringify(await restorer.status(args.get("--operation") ?? "")) + "\n");
  } else {
    const plan = await privateJson(args.get("--plan")) as HostedRestorePlan;
    // Open exclusively before any write. Keep this descriptor so a result
    // update cannot follow a replaced path or a symlink.
    const output = args.get("--out");
    if (!output || !isAbsolute(output)) fail("private_output_required");
    const file = await open(output, constants.O_RDWR | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
    try {
      await file.writeFile(JSON.stringify({ phase: "started", operationId: plan.scope.operationId, ...approval }) + "\n");
      await file.sync();
      const result = mode === "apply" ? await restorer.apply(plan)
        : await restorer.cancel(plan.scope.operationId, plan.manifestDigest);
      const final = JSON.stringify({ ...result, ...approval }) + "\n";
      await file.write(final, 0, "utf8");
      await file.truncate(Buffer.byteLength(final));
      await file.sync();
      process.stdout.write(JSON.stringify(result) + "\n");
    } finally { await file.close(); }

  }
}

main(process.argv.slice(2)).finally(async () => { await database?.close(); }).catch(error => {
  process.stderr.write(JSON.stringify({ ok: false, code: error instanceof HostedRestoreError ? error.code : "restore_failed",
    note: "Inspect status before retrying the same operation; raw error details were suppressed." }) + "\n");
  process.exitCode = 1;
});
