// Adapted from Cloud's Muse hint transport. Admission precedes every lookup;
// counters and visibility live in durable grant-owned Muse polling state.
const FEED_ID = /^sub_[a-f0-9]{32}$/;
const HEADERS = { "Cache-Control": "private, no-store" };
const WAIT_MS = 25_000;
const CHECK_INTERVAL_MS = 2_000;
const MAX_WAITING_FEEDS = 32;
const waitingFeeds = new Set<string>();

function waitForNextRead(ms: number, signal: AbortSignal) {
  if (signal.aborted) return Promise.resolve();
  return new Promise<void>((resolve) => {
    const finish = () => {
      clearTimeout(timer);
      signal.removeEventListener("abort", finish);
      resolve();
    };
    const timer = setTimeout(finish, ms);
    signal.addEventListener("abort", finish, { once: true });
  });
}

export async function museHintResponse(
  request: Request,
  feed: string,
  read: (id: string) => Promise<number | null>,
  admit: (id: string) => Promise<number | null>,
): Promise<Response> {
  const missing = () => Response.json({ error: "Feed not found" }, { status: 404, headers: HEADERS });
  if (!FEED_ID.test(feed)) return missing();

  const wait = new URL(request.url).searchParams.get("wait") === "25";
  const deadline = performance.now() + (wait ? WAIT_MS : 0);
  const tags = request.headers.get("if-none-match")?.split(",").map((tag) => tag.trim().replace(/^W\//, "")) ?? [];
  const retryAfter = await admit(feed);
  if (retryAfter !== null) {
    return Response.json({ error: "Too many requests" }, {
      status: 429, headers: { ...HEADERS, "Retry-After": String(retryAfter) },
    });
  }

  let sequence = await read(feed);
  if (sequence === null) return missing();

  const unchanged = (value: number) => new Response(null, {
    status: 304, headers: { ...HEADERS, ETag: `"${value}"` },
  });
  const changed = (value: number) => Response.json({ sequence: value }, {
    headers: { ...HEADERS, ETag: `"${value}"` },
  });
  if (tags.includes("*")) return unchanged(sequence);
  if (!tags.includes(`"${sequence}"`)) return changed(sequence);
  // Bound the database rechecks per instance. Immediate reads never need a
  // waiting slot, even when another client is already waiting on this feed.
  if (!wait || waitingFeeds.has(feed) || waitingFeeds.size >= MAX_WAITING_FEEDS) return unchanged(sequence);

  waitingFeeds.add(feed);
  try {
    while (sequence !== null) {
      const remaining = deadline - performance.now();
      if (remaining <= 0 || request.signal.aborted) return unchanged(sequence);
      await waitForNextRead(Math.min(remaining, CHECK_INTERVAL_MS), request.signal);
      if (request.signal.aborted) return unchanged(sequence);
      sequence = await read(feed);
      if (sequence !== null && !tags.includes(`"${sequence}"`)) return changed(sequence);
    }
    return missing();
  } finally {
    waitingFeeds.delete(feed);
  }
}
