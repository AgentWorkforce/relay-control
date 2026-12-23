import { randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { digest, sandbox, type Credentials } from "./sandbox.js";

const port = Number(process.env.PILOT_PORT ?? 47932);
const hosted = process.env.PILOT_ORIGIN !== undefined;
const origin = process.env.PILOT_ORIGIN ?? "http://127.0.0.1:" + port;
const url = new URL(origin);
if (hosted && (url.protocol !== "https:" || url.origin !== origin ||
    !process.env.PILOT_CREDENTIALS_FILE || !process.env.PILOT_DATA_DIR)) {
  throw Error("Provide the HTTPS origin, credential digest file and private data directory");
}
const generate = () => randomBytes(32).toString("base64url");
const local = hosted ? null : { owner: generate(), operator: generate(), partner: generate() };
const credentials: Credentials = local ? {
  partner: digest(local.partner), operator: digest(local.operator), owners: { maya: digest(local.owner) },
} : JSON.parse(await readFile(process.env.PILOT_CREDENTIALS_FILE!, "utf8"));
const { handler, close } = await sandbox(credentials, hosted ? process.env.PILOT_DATA_DIR : undefined);
const files = new Map(await Promise.all(["index.html","guide.html","pilot.js","pilot.css","openapi.yaml"].map(async name =>
  ["/" + name, await readFile(new URL(name, import.meta.url))] as const)));
files.set("/openapi.yaml", Buffer.from(files.get("/openapi.yaml")!.toString().replace("http://127.0.0.1:47932/v1",origin + "/v1")));
files.set("/guide", Buffer.from(files.get("/guide.html")!.toString().replace("PILOT_BASE",origin)));
files.delete("/guide.html");
const buckets = new Map<string, {start:number; count:number}>();
const server = createServer(async (req,res) => {
  res.setHeader("Content-Security-Policy","default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'");
  res.setHeader("Cache-Control","no-store");
  res.setHeader("Referrer-Policy","no-referrer");
  res.setHeader("X-Content-Type-Options","nosniff");
  res.setHeader("X-Robots-Tag","noindex, nofollow");
  if (req.headers.host !== url.host || req.headers.origin && req.headers.origin !== origin) {
    res.writeHead(403).end(); return;
  }
  try {
    const path = req.url === "/" ? "/index.html" : req.url!;
    if (files.has(path)) {
      res.setHeader("Content-Type", path.endsWith("js") ? "text/javascript" : path.endsWith("css") ?
        "text/css" : path.endsWith("yaml") ? "application/yaml" : "text/html");
      res.end(files.get(path)); return;
    }
    if (path === "/health") { res.writeHead(200).end("ok"); return; }
    if (!path.startsWith("/v1/")) { res.writeHead(404).end(); return; }
    const auth = req.headers.authorization ?? "";
    const match = /^Bearer ([^\s]+)$/i.exec(auth);
    const hash = match && digest(match[1]!);
    const bucket = hash && [credentials.partner,credentials.operator,...Object.values(credentials.owners)].includes(hash) ? hash : "anonymous";
    const now = Date.now();
    const old = buckets.get(bucket);
    const current = old && now - old.start < 60000 ? old : {start:now,count:0};
    buckets.set(bucket,current);
    if (++current.count > 120) {
      res.writeHead(429, {"Retry-After":"60","Content-Type":"application/json"}).end('{"error":"rate_limited"}'); return;
    }
    if (hosted && (req.headers.origin || req.headers["sec-fetch-site"]) && hash === credentials.partner) { res.writeHead(403).end(); return; }
    const chunks: Buffer[] = [];
    let bytes = 0;
    for await (const chunk of req) {
      if ((bytes += chunk.length) > 65536) { res.writeHead(413).end(); return; }
      chunks.push(chunk);
    }
    const response = await handler(new Request(origin + path, {
      method: req.method, headers: { authorization: auth, "content-type": req.headers["content-type"] ?? "" },
      body: bytes ? Buffer.concat(chunks) : undefined,
    }));
    res.writeHead(response.status, Object.fromEntries(response.headers.entries()));
    res.end(await response.text());
  } catch { res.writeHead(400).end(); }
});
server.listen(port, hosted ? "0.0.0.0" : "127.0.0.1", () => {
  if (!local) { console.log("Synthetic pilot listening on port " + port); return; }
  console.log("Synthetic pilot only. Open the two session links in separate tabs.");
  console.log("Customer " + origin + "/#owner/" + local.owner);
  console.log("Dashboard " + origin + "/#partner/" + local.operator);
  console.log("Partner API token for this local process only " + local.partner);
});
for (const signal of ["SIGTERM","SIGINT"]) process.once(signal, () => server.close(() => void close()));
