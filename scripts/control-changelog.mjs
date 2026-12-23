// Offline and stdout-only. Compare committed objects without checking out or executing either tree.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { isDeepStrictEqual, parseArgs } from "node:util";
import { parseDocument } from "yaml";
import { z } from "zod";

const usage = "node scripts/control-changelog.mjs --before REF --after REF [--before-release TAG] [--after-release TAG] [--staging-evidence FILE] [--format markdown|json]";
const origin = "https://github.com/AgentWorkforce/relay-control";
const git = (...args) => execFileSync("git", ["--no-replace-objects", ...args], {
  env: {...process.env, GIT_NO_LAZY_FETCH: "1", GIT_ALLOW_PROTOCOL: ""},
  encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], maxBuffer: 32 * 1024 * 1024,
});
function endpoint(ref, release) {
  if (!ref || !/^[a-zA-Z0-9][a-zA-Z0-9_./-]*$/.test(ref) || ref.includes("..")) throw Error();
  const sha = git("rev-parse", "--verify", "--end-of-options", ref + "^{commit}").trim();
  if (release !== undefined && !/^v?\d+\.\d+\.\d+(?:-[a-z0-9.-]+)?$/.test(release)) throw Error();
  return { sha, release: release ?? null };
}

const evidence = z.strictObject({
  sourceSha: z.string().regex(/^[a-f\d]{40}$/),
  imageDigest: z.string().regex(/^sha256:[a-f\d]{64}$/),
  observedAt: z.iso.datetime(),
  deploymentRun: z.string().regex(/^[1-9]\d{0,19}$/),
});
function staging(path, range) {
  if (!path) return null;
  const input = z.strictObject({before:evidence.optional(), after:evidence.optional()}).parse(JSON.parse(readFileSync(path, "utf8")));
  if (!input.before && !input.after) throw Error();
  for (const side of ["before","after"]) if (input[side] && input[side].sourceSha !== range[side].sha) throw Error();
  return {source:"operator-supplied", before:input.before ?? null, after:input.after ?? null};
}

function contract(sha) {
  const operations = new Map(), components = new Map();
  if (!git("ls-tree", sha, "--", "openapi.yaml")) return { operations, components, shared:null };
  const files = new Map();
  function read(file) {
    if (!files.has(file)) {
      if (files.size >= 32) throw Error();
      const document = parseDocument(git("cat-file","blob",sha+":"+file), {logLevel:"silent"});
      if (document.errors.length || document.warnings.length) throw Error();
      files.set(file, document.toJS({maxAliasCount:100}));
    }
    return files.get(file);
  }
  const api = read("openapi.yaml");
  function pathItem(raw) {
    if (!Object.hasOwn(raw,"$ref")) return raw;
    const match = /^(?:[.]\/)?((?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_.-]+[.]ya?ml)?#(\/[^#%]+)$/.exec(raw.$ref);
    if (!match || Object.keys(raw).length !== 1) throw Error();
    let target = read(match[1] ?? "openapi.yaml");
    for (const part of match[2].slice(1).split("/")) {
      if (/~(?![01])/.test(part)) throw Error();
      const key = part.replaceAll("~1","/").replaceAll("~0","~");
      if (!Object.hasOwn(target,key)) throw Error();
      target = target[key];
    }
    if (!target || typeof target !== "object" || Array.isArray(target) || Object.hasOwn(target,"$ref")) throw Error();
    return target;
  }
  if (!api?.openapi || !api.paths || typeof api.paths !== "object" || Array.isArray(api.paths)) throw Error();
  for (const [path,raw] of Object.entries(api.paths)) {
    if (!path.startsWith("/")) continue;
    const item = pathItem(raw);
    for (const method of ["get","head","post","put","patch","delete","options","trace"]) {
      if (Object.hasOwn(item, method)) operations.set(method.toUpperCase()+" "+path,
        [item[method],item.parameters,item.servers,raw.$ref]);
    }
  }
  for (const [group,values] of Object.entries(api.components ?? {})) {
    for (const [key,value] of Object.entries(values)) components.set(group+"/"+key,value);
  }
  return {operations, components, shared:[api.openapi,api.security,api.servers,api.webhooks]};
}
function delta(a,b) {
  const added = [], removed = [], changed = [];
  for (const key of [...new Set([...a.keys(),...b.keys()])].sort()) {
    if (!a.has(key)) added.push(key);
    else if (!b.has(key)) removed.push(key);
    else if (!isDeepStrictEqual(a.get(key), b.get(key))) changed.push(key);
  }
  return {added,removed,changed};
}

// Do not export author addresses, commit bodies, branch names, raw diffs or config values.
function summary(text) {
  const clean = text.replace(/[\p{Cc}\p{Cf}]/gu," ").trim();
  if (!clean || /@|:\/\/|bearer\s|(?:token|password|secret|api[_-]?key)\s*[:=]|[\w-]{40,}/i.test(clean)) return "[summary withheld]";
  return [...clean].slice(0,160).join("");
}
function record(sha,parent) {
  const [unix,subject,body] = git("show","-s","--no-show-signature","--format=%ct%x00%s%x00%b",sha).split("\0");
  const merge = /^Merge pull request #(\d+) from /.exec(subject);
  const squash = / \(#(\d+)\)$/.exec(subject);
  const number = merge?.[1] ?? squash?.[1] ?? null;
  const title = merge ? body.trim().split("\n")[0] : subject.replace(/ \(#\d+\)$/,"");
  const paths = git("diff-tree","--no-renames","--no-ext-diff","--no-textconv","--name-only","-r","-z",parent,sha)
    .split("\0").filter(Boolean);
  const areas = Object.entries({
    OpenAPI:/^openapi\.yaml$/, MCP:/^src\/(?:mcp|shepherd)\//, HTTP:/^src\/(?:app\.ts|.*\/routes\.ts)$/,
    contracts:/^contracts\//, migrations:/^migrations\//, runtime:/^src\//,
    tests:/^test\//, CI:/^\.github\/workflows\//, documentation:/^(?:docs\/|[^/]+\.md$)/,
  }).filter(([,pattern]) => paths.some(p => pattern.test(p))).map(([area]) => area);
  const committedAt = new Date(Number(unix)*1000).toISOString();
  return {
    id:(number ? "pr-" : "commit-") + committedAt.slice(0,10) + "-" + (number ?? sha),
    sha, parent, committedAt, pullRequest:number, summary:summary(title), areas,
    migrations:paths.flatMap(p => /^migrations\/(\d+)_.*\.sql$/.exec(p)?.slice(1) ?? []).sort(),
  };
}
function build(options) {
  const before = endpoint(options.before,options["before-release"]);
  const after = endpoint(options.after,options["after-release"]);
  const range = { before, after };
  const stagingEvidence = staging(options["staging-evidence"],range);
  const records = [];
  let previous = before.sha;
  const commits = git("rev-list","--reverse","--first-parent","--parents",before.sha+".."+after.sha).trim();
  for (const line of commits.split("\n").filter(Boolean)) {
    const [sha,parent] = line.split(" ");
    if (parent !== previous) throw Error();
    records.push(record(sha,parent));
    previous = sha;
  }
  if (previous !== after.sha) throw Error();
  const a = contract(before.sha), b = contract(after.sha);
  const openapi = {operations:delta(a.operations,b.operations), components:delta(a.components,b.components),
    sharedChanged:!isDeepStrictEqual(a.shared,b.shared)};
  return {version:1,range,records,openapi,stagingEvidence};
}

const escape = text => text.replace(/[\p{Cc}\p{Cf}]/gu," ").replace(/[\\`*_{}[\]()<>#+.!|~@&-]/g,"\\$&");
function markdown({range,records,openapi,stagingEvidence}) {
  const lines = ["# Relay Control API changelog",""];
  for (const [side,entry] of Object.entries(range)) {
    lines.push("- "+side+(entry.release ? " "+entry.release : "")+" ["+entry.sha+"]("+origin+"/commit/"+entry.sha+")");
  }
  lines.push("", "## OpenAPI changes", "");
  for (const section of ["operations","components"]) {
    for (const [kind,keys] of Object.entries(openapi[section])) {
      for (const key of keys) lines.push("- "+kind+" "+section+" "+escape(key));
    }
  }
  if (openapi.sharedChanged) lines.push("- Shared OpenAPI settings changed");
  if (lines.at(-1)==="") lines.push("No detected operation, component or shared setting changes.");
  lines.push("", "## First-parent changes", "");
  if (!records.length) lines.push("No commits in this range.");
  for (const row of records) {
    const link = row.pullRequest ? "[#"+row.pullRequest+"]("+origin+"/pull/"+row.pullRequest+") " : "";
    lines.push("- "+row.committedAt.slice(0,10)+" "+link+"["+row.sha.slice(0,12)+"]("+origin+"/commit/"+row.sha+") "+
      escape(row.summary)+" ("+(row.areas.join(", ") || "other")+(row.migrations.length ? " "+row.migrations.join(", ") : "")+")");
  }
  lines.push("", "## Staging evidence", "");
  if (!stagingEvidence) lines.push("None supplied. Source history does not establish deployment.");
  else {
    lines.push("Operator-supplied observations. No live verification.","");
    for (const side of ["before","after"]) {
      const entry = stagingEvidence[side];
      lines.push("- "+side+" "+(entry ? [entry.sourceSha,entry.imageDigest,entry.observedAt,"run "+entry.deploymentRun].join(" · ") : "unknown"));
    }
  }
  return lines.join("\n");
}

try {
  const names = ["before","after","before-release","after-release","staging-evidence","format"];
  const {values,tokens} = parseArgs({tokens:true,options:{...Object.fromEntries(names.map(k=>[k,{type:"string"}])),help:{type:"boolean"}}});
  if (tokens.length !== new Set(tokens.map(t=>t.name)).size) throw Error();
  if (values.help) console.log(usage);
  else {
    if (!["markdown","json"].includes(values.format ?? "markdown")) throw Error();
    const report = build(values);
    console.log(values.format === "json" ? JSON.stringify(report,null,2) : markdown(report));
  }
} catch {
  console.error("Cannot generate changelog. Check the local first-parent range, OpenAPI documents and optional staging evidence.\n"+usage);
  process.exitCode = 1;
}
