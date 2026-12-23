import { createHash } from "node:crypto";
import { closeSync, constants, existsSync, fstatSync, lstatSync, mkdirSync, openSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { isAbsolute, normalize } from "node:path";

/** Explicit local composition for the development server, never production config. */
export interface DevControlConfig {
  relaycastOrigin: string;
  bootstrapToken: string;
  encryptionKey: Buffer;
}

function requireSupportedHost(): void {
  if (process.platform === "win32" || typeof process.getuid !== "function" || typeof constants.O_NOFOLLOW !== "number") {
    throw new Error("Real-Engine development mode requires POSIX private-file and no-follow protections; Windows is unsupported");
  }
}

export function readPrivateDevJson(file: string, label: string): unknown {
  requireSupportedHost();
  if (!lstatSync(file).isFile()) {
    throw new Error(`${label} must be an owned private regular file`);
  }
  let value: unknown;
  // Check and read the opened object, not a path another process can replace.
  const descriptor = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const metadata = fstatSync(descriptor);
    if (!metadata.isFile() ||
        metadata.uid !== process.getuid!() || (metadata.mode & 0o077) !== 0) {
      throw new Error(`${label} must be an owned private regular file`);
    }
    try { value = JSON.parse(readFileSync(descriptor, "utf8")); }
    catch { throw new Error(`${label} must contain valid JSON`); }
  } finally { closeSync(descriptor); }
  return value;
}

const repeatedByte = (hex: string) => new Set(Buffer.from(hex, "hex")).size < 2;

export function readDevControlConfig(file: string): DevControlConfig {
  const value = readPrivateDevJson(file, "DEV_CONTROL_CONFIG_FILE");
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("DEV_CONTROL_CONFIG_FILE must contain a configuration object");
  }
  const config = value as Record<string, unknown>;
  const allowed = new Set(["relaycastOrigin", "bootstrapToken", "encryptionKeyHex"]);
  if (Object.keys(config).some((key) => !allowed.has(key))) {
    throw new Error("DEV_CONTROL_CONFIG_FILE contains an unsupported field");
  }
  let origin: URL;
  try { origin = new URL(typeof config.relaycastOrigin === "string" ? config.relaycastOrigin : ""); }
  catch { throw new Error("relaycastOrigin must be an explicit loopback HTTP origin"); }
  if (origin.protocol !== "http:" ||
      !["127.0.0.1", "localhost", "[::1]"].includes(origin.hostname) ||
      origin.username || origin.password || origin.pathname !== "/" || origin.search || origin.hash) {
    throw new Error("relaycastOrigin must be an explicit loopback HTTP origin");
  }
  if (typeof config.bootstrapToken !== "string" || !/^(?:[0-9a-f]{2}){32,64}$/i.test(config.bootstrapToken) || repeatedByte(config.bootstrapToken)) {
    throw new Error("bootstrapToken must be a generated 32-64 byte hexadecimal value");
  }
  if (typeof config.encryptionKeyHex !== "string" || !/^[0-9a-f]{64}$/i.test(config.encryptionKeyHex) || repeatedByte(config.encryptionKeyHex)) {
    throw new Error("encryptionKeyHex must be a generated 32 byte hexadecimal value");
  }
  return {
    relaycastOrigin: origin.origin,
    bootstrapToken: config.bootstrapToken,
    encryptionKey: Buffer.from(config.encryptionKeyHex, "hex"),
  };
}

/** Prevent a fixture DB or a different Engine/key configuration entering this mode. */
export function prepareDevDataDirectory(directory: string, config: DevControlConfig | null): void {
  directory = normalize(directory).replace(/\/+$/, "") || "/";
  const marker = `${directory}.real-engine.json`;
  if (!config) {
    if (existsSync(marker)) throw new Error("This development database requires its explicit real-Engine configuration");
    return;
  }
  requireSupportedHost();
  if (!isAbsolute(directory)) throw new Error("The real-Engine DEV_PGLITE_DIR must be absolute");
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  const metadata = lstatSync(directory);
  if (!metadata.isDirectory() || metadata.isSymbolicLink() || metadata.uid !== process.getuid!() || (metadata.mode & 0o077) !== 0) {
    throw new Error("The real-Engine DEV_PGLITE_DIR must be an owned private directory");
  }
  const fingerprint = createHash("sha256").update(JSON.stringify([
    config.relaycastOrigin, config.bootstrapToken, config.encryptionKey.toString("hex"),
  ])).digest("hex");
  if (existsSync(marker)) {
    const stored = readPrivateDevJson(marker, "Development database mode marker");
    if (!stored || typeof stored !== "object" || Array.isArray(stored) ||
        (stored as Record<string, unknown>).version !== 1 ||
        (stored as Record<string, unknown>).configSha256 !== fingerprint) {
      throw new Error("The development database belongs to a different configuration; use a fresh private DEV_PGLITE_DIR");
    }
    return;
  }
  if (readdirSync(directory).length) {
    throw new Error("An existing unmarked database cannot enter real-Engine mode; use a fresh private DEV_PGLITE_DIR");
  }
  writeFileSync(marker, JSON.stringify({ version: 1, configSha256: fingerprint }) + "\n", { flag: "wx", mode: 0o600 });
}
