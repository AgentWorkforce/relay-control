import { createServer } from "node:http";
import { readFile } from "node:fs/promises";

const port = Number(process.env.ONBOARDING_PORT ?? 47933);
const origin = new URL("http://127.0.0.1:" + port);
const assets = new Map(await Promise.all(["index.html", "onboarding.css", "onboarding.mjs", "client.mjs", "demo.mjs",
  "assets/inter-latin.woff2", "assets/sora-latin.woff2", "assets/openai.svg", "assets/grokbot.png"].map(async file => [
  "/" + file, await readFile(new URL(file, import.meta.url)),
])));
const server = createServer((request, response) => {
  response.setHeader("Content-Security-Policy", "default-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'");
  response.setHeader("Cache-Control", "no-store");
  response.setHeader("Referrer-Policy", "no-referrer");
  response.setHeader("X-Content-Type-Options", "nosniff");
  if (request.headers.host !== origin.host || request.headers.origin && request.headers.origin !== origin.origin) {
    response.writeHead(403).end(); return;
  }
  const path = request.url === "/" ? "/index.html" : request.url;
  if (request.method !== "GET" && request.method !== "HEAD") { response.writeHead(405).end(); return; }
  if (!assets.has(path)) { response.writeHead(404).end(); return; }
  response.setHeader("Content-Type", path.endsWith(".mjs") ? "text/javascript" : path.endsWith(".css") ? "text/css"
    : path.endsWith(".woff2") ? "font/woff2" : path.endsWith(".svg") ? "image/svg+xml"
      : path.endsWith(".png") ? "image/png" : "text/html");
  response.end(request.method === "HEAD" ? undefined : assets.get(path));
});
server.listen(port, "127.0.0.1", () => {
  origin.port = String(server.address().port);
  console.log("Fictional onboarding demo: " + origin.origin);
});
for (const signal of ["SIGINT", "SIGTERM"]) process.once(signal, () => server.close());
