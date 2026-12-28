/**
 * Leaves 16 KiB for RPC fields/title/identifier/metadata in the ordinary 64 KiB
 * HTTP cap. Route tests include 8 KiB of metadata; clients must still keep the
 * complete serialized envelope within 64 KiB, including optional JSON escaping.
 */
export const ARTIFACT_MAX_CONTENT_JSON_BYTES = 48 * 1024;
/** The largest possible source at that budget (ASCII with no escapes). */
export const ARTIFACT_MAX_CONTENT_CHARS = ARTIFACT_MAX_CONTENT_JSON_BYTES - 2;

export function artifactSourceBytes(content: string): number {
  return new TextEncoder().encode(JSON.stringify(content)).byteLength;
}

export function artifactSourceFits(content: string): boolean {
  return content.length <= ARTIFACT_MAX_CONTENT_CHARS && artifactSourceBytes(content) <= ARTIFACT_MAX_CONTENT_JSON_BYTES;
}
