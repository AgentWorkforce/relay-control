// Create an allowlisted standalone artifact, excluding all local credentials and data.
import { mkdir, copyFile } from "node:fs/promises";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "../..");
const out = resolve(root, "dist/pilot");
const web = resolve(out, "examples/assistant-pilot");
await mkdir(web, {recursive: true});
await mkdir(resolve(out, "migrations"), {recursive: true});
for (const file of ["package.json","package-lock.json","Dockerfile"]) {
  await copyFile(resolve(here,file),resolve(out,file));
}
for (const file of ["index.html","guide.html","pilot.css","pilot.js","openapi.yaml"]) {
  await copyFile(resolve(here,file),resolve(web,file));
}
const migration = "migrations/0128_assistant_connections.sql";
await copyFile(resolve(root,migration),resolve(out,migration));
await build({
  entryPoints: [resolve(here,"server.ts")], outfile: resolve(web,"server.mjs"),
  bundle: true, format: "esm", platform: "node", target: "node22", packages: "external",
});
