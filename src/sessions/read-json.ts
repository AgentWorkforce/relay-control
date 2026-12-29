import {UpstreamError} from "../relayhistory.js";

/** Bound the encoded body before decoding JSON, including fields schemas ignore. */
export async function readResponseJson(response: Response, maxBytes?: number, signal?: AbortSignal): Promise<unknown> {
  if (maxBytes === undefined) return response.json();
  const reader = response.body?.getReader();
  if (!reader) throw new UpstreamError("read", response.status);
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      signal?.throwIfAborted();
      const part = await reader.read();
      if (part.done) break;
      size += part.value.byteLength;
      if (size > maxBytes) throw new UpstreamError("read", response.status, "Session read response exceeded size limit");
      chunks.push(part.value);
    }
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } finally {
    await reader.cancel().catch(() => {});
  }
}
