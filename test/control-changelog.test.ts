import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("../scripts/control-changelog.mjs", import.meta.url));

test("Control changelog follows first parents, includes direct changes and never infers staging", t => {
  const cwd = mkdtempSync(join(tmpdir(), "control-changelog-"));
  t.after(() => rmSync(cwd, {recursive:true, force:true}));
  const env = { PATH: process.env.PATH, HOME:cwd, GIT_CONFIG_NOSYSTEM:"1",
    GIT_AUTHOR_NAME:"Test", GIT_COMMITTER_NAME:"Test", GIT_AUTHOR_EMAIL:"private@example.invalid",
    GIT_COMMITTER_EMAIL:"private@example.invalid", GIT_AUTHOR_DATE:"2026-01-02T03:04:05+00:00",
    GIT_COMMITTER_DATE:"2026-01-02T03:04:05+00:00" };
  const git = (...args: string[]) => execFileSync("git",args,{cwd,env,encoding:"utf8"}).trim();
  const write = (name: string, body: string) => writeFileSync(join(cwd,name),body);
  const commit = (message:string,...parents:string[]) => {
    git("add","--all");
    return git("commit-tree",git("write-tree"),...parents.flatMap(sha=>["-p",sha]),"-m",message);
  };
  const run = (...args:string[]) => spawnSync(process.execPath,[script,...args],{cwd,env,encoding:"utf8"});
  git("init","-q","-b","main");
  write("openapi.yaml",`openapi: 3.1.0
paths:
  /old: {delete: {}}
  /changed: {get: {summary: old}}
components: {schemas: {Product: {type: string}}}
`);
  const before = commit("initial");
  write("openapi.yaml",`openapi: 3.1.0
paths:
  /changed: {get: {summary: new}}
  /new: {post: {description: private-description}}
components: {schemas: {Product: {type: number}}}
`);
  const direct = commit("fix(api): update contract",before);
  mkdirSync(join(cwd,"src/mcp"),{recursive:true});
  write("src/mcp/tools.ts","not executable");
  const side = commit("side branch detail",before);
  const merge = commit("Merge pull request #42 from org/private-branch\n\nAdd tools\n\nprivate-body",direct,side);
  mkdirSync(join(cwd,"migrations"));
  write("migrations/0011_sample.sql","private-content");
  const squash = commit("feat: migrate (#44)",merge);
  const after = commit("secret=private-value",squash);
  git("update-ref","refs/heads/main",after);
  const range = ["--before",before,"--after","main","--before-release","0.5.76","--after-release","0.5.77"];
  const args = [...range,"--format","json"];
  const first = run(...args);
  assert.equal(first.status,0,first.stderr);
  const report = JSON.parse(first.stdout);
  assert.equal(report.range.before.sha,before);
  assert.equal(report.range.after.sha,after);
  assert.equal(report.range.after.release,"0.5.77");
  assert.deepEqual(report.records.map((r:{sha:string})=>r.sha),[direct,merge,squash,after]);
  assert.deepEqual(report.records.map((r:{pullRequest:string|null})=>r.pullRequest),[null,"42","44",null]);
  assert.equal(report.records[1].summary,"Add tools");
  assert.ok(report.records[1].areas.includes("MCP"));
  assert.deepEqual(report.records[2].migrations,["0011"]);
  assert.deepEqual(report.openapi.operations,{added:["POST /new"],removed:["DELETE /old"],changed:["GET /changed"]});
  assert.deepEqual(report.openapi.components.changed,["schemas/Product"]);
  assert.equal(report.stagingEvidence,null);
  assert.doesNotMatch(first.stdout,/private|side branch detail/);
  write("openapi.yaml","dirty working tree");
  assert.equal(run(...args).stdout,first.stdout);
  const markdown = run(...range).stdout;
  assert.match(markdown,/Source history does not establish deployment/);
  assert.match(markdown,/relay-control\/pull\/42/);
  assert.doesNotMatch(markdown,/private/);
  const observation = {sourceSha:after,imageDigest:"sha256:"+"a".repeat(64),deploymentRun:"1234",observedAt:"2026-01-03T00:00:00Z"};
  write("evidence.json",JSON.stringify({after:observation}));
  const staged = run(...args,"--staging-evidence","evidence.json");
  assert.deepEqual(JSON.parse(staged.stdout).stagingEvidence,{source:"operator-supplied",after:observation,before:null});
  for (const bad of [{before:observation},{after:{...observation,token:"private"}},{}, {after:{...observation,deploymentRun:"private"}}]) {
    write("evidence.json",JSON.stringify(bad));
    const result = run(...args,"--staging-evidence","evidence.json");
    assert.notEqual(result.status,0);
    assert.equal(result.stdout,"");
    assert.doesNotMatch(result.stderr,/private/);
  }
  for (const invalid of [["--before",after,"--after",before],["--before",side,"--after",after],
    ["--before",before], [...args,"--after",after], ["--before","--help","--after",after]]) {
    const result = run(...invalid);
    assert.notEqual(result.status,0);
    assert.equal(result.stdout,"");
  }
  assert.equal(git("rev-parse","HEAD"),after);

  const route = "/cloud/api/v1/workspaces/{workspaceId}/directory/groups";
  const pointer = "#/paths/~1api~1v1~1workspaces~1{workspaceId}~1directory~1groups";
  const pathRef = (file:string) => write("openapi.yaml",
    `openapi: 3.1.0\npaths:\n  ${route}:\n    $ref: "${file}${pointer}"\n`);
  const file = "docs/directory-groups-openapi.yaml";
  mkdirSync(join(cwd,"docs"));
  pathRef("./"+file);
  const group = (summary:string) => write(file,
    `paths:\n  /api/v1/workspaces/{workspaceId}/directory/groups:\n    get: {summary: ${summary}}\n`);
  group("original");
  const original = commit("group route",after);
  group("new");
  const revised = commit("group change",original);
  const compare = (end:string) => run("--before",original,"--after",end,"--format","json");
  assert.deepEqual(JSON.parse(compare(revised).stdout).openapi.operations.changed,["GET "+route]);
  write("openapi.yaml","openapi: 3.1.0\npaths: {}\n");
  assert.deepEqual(JSON.parse(compare(commit("remove",original)).stdout).openapi.operations.removed,["GET "+route]);
  for (const unsafe of ["../outside.yaml","https://example.invalid/group.yaml","./missing.yaml"]) {
    pathRef(unsafe);
    assert.notEqual(compare(commit("invalid",original)).status,0);
  }
});
