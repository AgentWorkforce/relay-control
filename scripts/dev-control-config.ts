import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync } from "node:fs";

/** Explicit local composition for the development server, never production config. */
export interface DevControlConfig {
  relaycastOrigin: string;
  bootstrapToken: string;
  encryptionKey: Buffer;
}

export function readDevControlConfig(file: string): DevControlConfig {
  if (!lstatSync(file).isFile()) {
    throw new Error("DEV_CONTROL_CONFIG_FILE must be an owned private regular file");
  }
  let value: unknown;
  // Check and read the opened object, not a path another process can replace.
  const descriptor = openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    const metadata = fstatSync(descriptor);
    if (!metadata.isFile() ||
        (typeof process.getuid === "function" && metadata.uid !== process.getuid()) ||
        (process.platform !== "win32" && (metadata.mode & 0o077) !== 0)) {
      throw new Error("DEV_CONTROL_CONFIG_FILE must be an owned private regular file");
    }
    try { value = JSON.parse(readFileSync(descriptor, "utf8")); }
    catch { throw new Error("DEV_CONTROL_CONFIG_FILE must contain valid JSON"); }
  } finally { closeSync(descriptor); }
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
  if (typeof config.bootstrapToken !== "string" || !/^[0-9a-f]{64,128}$/i.test(config.bootstrapToken)) {
    throw new Error("bootstrapToken must be a generated 32-64 byte hexadecimal value");
  }
  if (typeof config.encryptionKeyHex !== "string" || !/^[0-9a-f]{64}$/i.test(config.encryptionKeyHex)) {
    throw new Error("encryptionKeyHex must be a generated 32 byte hexadecimal value");
  }
  return {
    relaycastOrigin: origin.origin,
    bootstrapToken: config.bootstrapToken,
    encryptionKey: Buffer.from(config.encryptionKeyHex, "hex"),
  };
}
