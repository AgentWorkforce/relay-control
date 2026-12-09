import assert from "node:assert/strict";
import { createServer } from "node:net";
import test from "node:test";
import tls from "node:tls";

// IANA TLS Supported Groups: hybrid X25519 + ML-KEM-768, and classical X25519.
const X25519MLKEM768 = 0x11ec;
const X25519 = 0x001d;
const TLS_1_2 = 0x0303;
const SUPPORTED_GROUPS = 10;
const SUPPORTED_VERSIONS = 43;

test("default TLS group list includes X25519MLKEM768", async () => {
  assert.equal(tls.DEFAULT_ECDH_CURVE, "auto");
  assert.equal(tls.DEFAULT_MIN_VERSION, "TLSv1.2");

  const hello = clientHelloExtensions(await captureDefaultClientHello());
  const groups = namedGroups(extension(hello, SUPPORTED_GROUPS));
  const versions = protocolVersions(extension(hello, SUPPORTED_VERSIONS));
  const runtime = `node ${process.version}, openssl ${process.versions.openssl}`;

  assert.ok(groups.includes(X25519MLKEM768),
    `${runtime} default groups ${groups.map(hex).join(",")} omit X25519MLKEM768`);
  assert.ok(groups.includes(X25519),
    `${runtime} default groups ${groups.map(hex).join(",")} omit classical X25519`);
  assert.ok(versions.includes(TLS_1_2),
    `${runtime} supported versions ${versions.map(hex).join(",")} omit TLS 1.2`);
});

// Reads the ClientHello Node sends for tls.connect() with no ciphers and no
// ecdhCurve, so the assertion is the OpenSSL default group list.
function captureDefaultClientHello(): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const server = createServer();
    const timer = setTimeout(() => settle(new Error("timed out waiting for a TLS ClientHello")), 5_000);
    const settle = (error?: Error, hello?: Buffer) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      server.close();
      if (error) reject(error);
      else if (hello) resolve(hello);
      else reject(new Error("missing ClientHello"));
    };

    server.on("connection", (socket) => {
      const chunks: Buffer[] = [];
      socket.on("error", () => {});
      socket.on("data", (chunk: Buffer) => {
        chunks.push(chunk);
        const buf = Buffer.concat(chunks);
        if (buf.length < 5) return;
        const total = 5 + buf.readUInt16BE(3);
        if (buf.length < total) return;
        socket.end();
        settle(undefined, buf.subarray(0, total));
      });
    });
    server.on("error", (error) => settle(error));
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (address === null || typeof address === "string") {
        settle(new Error("expected the probe to listen on a TCP port"));
        return;
      }
      const client = tls.connect({
        host: "127.0.0.1",
        port: address.port,
        rejectUnauthorized: false,
      });
      client.on("error", () => {});
    });
  });
}

function clientHelloExtensions(record: Buffer): Map<number, Buffer> {
  if (record.length < 5 || record.readUInt8(0) !== 0x16) throw new Error("expected a TLS handshake record");
  const recordLength = record.readUInt16BE(3);
  const handshake = record.subarray(5, 5 + recordLength);
  if (handshake.length < 4 || handshake.readUInt8(0) !== 0x01) throw new Error("expected a ClientHello");
  const helloLength = handshake.readUIntBE(1, 3);
  const body = handshake.subarray(4, 4 + helloLength);
  if (body.length < helloLength) throw new Error("truncated ClientHello");

  let offset = 2 + 32;
  const sessionLength = readCount(body, offset, 1);
  offset = skip(body, offset + 1, sessionLength);
  const cipherLength = readCount(body, offset, 2);
  offset = skip(body, offset + 2, cipherLength);
  const compressionLength = readCount(body, offset, 1);
  offset = skip(body, offset + 1, compressionLength);
  const extensionsLength = readCount(body, offset, 2);
  offset += 2;
  const end = offset + extensionsLength;
  if (end > body.length) throw new Error("truncated ClientHello extensions");

  const found = new Map<number, Buffer>();
  while (offset + 4 <= end) {
    const type = body.readUInt16BE(offset);
    const length = body.readUInt16BE(offset + 2);
    offset += 4;
    if (offset + length > end) throw new Error(`truncated extension ${type}`);
    found.set(type, body.subarray(offset, offset + length));
    offset += length;
  }
  return found;
}

function extension(extensions: Map<number, Buffer>, type: number): Buffer {
  const data = extensions.get(type);
  if (!data) throw new Error(`ClientHello is missing extension ${type}`);
  return data;
}

function namedGroups(data: Buffer): number[] {
  const listLength = readCount(data, 0, 2);
  if (2 + listLength > data.length) throw new Error("truncated supported_groups");
  const groups: number[] = [];
  for (let offset = 2; offset + 2 <= 2 + listLength; offset += 2) {
    groups.push(data.readUInt16BE(offset));
  }
  return groups;
}

function protocolVersions(data: Buffer): number[] {
  const listLength = readCount(data, 0, 1);
  if (1 + listLength > data.length) throw new Error("truncated supported_versions");
  const versions: number[] = [];
  for (let offset = 1; offset + 2 <= 1 + listLength; offset += 2) {
    versions.push(data.readUInt16BE(offset));
  }
  return versions;
}

function readCount(buf: Buffer, offset: number, bytes: 1 | 2): number {
  if (offset < 0 || offset + bytes > buf.length) {
    throw new Error(`truncated TLS message at ${offset}`);
  }
  return bytes === 1 ? buf.readUInt8(offset) : buf.readUInt16BE(offset);
}

function skip(buf: Buffer, offset: number, length: number): number {
  if (length < 0 || offset + length > buf.length) throw new Error(`truncated TLS vector at ${offset}`);
  return offset + length;
}

function hex(value: number): string {
  return `0x${value.toString(16).padStart(4, "0")}`;
}
