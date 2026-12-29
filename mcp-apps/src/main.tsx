import { AppBridge, applyHostStyleVariables } from "./bridge";
import { createRoot } from "react-dom/client";
import { useEffect, useRef, useState } from "react";
import { SessionHistory } from "./history";
import {
  buildSessionContext,
  isUncertainAttachmentFailure,
  parseSearch,
  parseSession,
  sessionGraphKey,
  type SearchPage,
  type SessionEvent,
  type SessionPage,
} from "./contracts";

const bridge = new AppBridge({ name: "Agent Relay", version: "0.1.0" });
const REQUEST_TIMEOUT = 15_000;
// The server permits bounded cross-session History search up to 30s. Leave
// response-delivery headroom without extending transcript or context writes.
const SEARCH_REQUEST_TIMEOUT = 35_000;
// Transcript + bounded catalog/probe batches can outlive an ordinary page read.
const LINEAGE_REQUEST_TIMEOUT = 45_000;
function defaultSearchDates() {
  const now = Date.now();
  return { from: new Date(now - 90 * 86_400_000).toISOString().slice(0, 10), to: new Date(now).toISOString().slice(0, 10) };
}
function message(error: unknown): string {
  return error instanceof Error
    ? error.message
    : "Something went wrong. Please try again.";
}
async function tool(
  name: string,
  args: Record<string, unknown>,
): Promise<unknown> {
  const result = await bridge.callServerTool(
    { name, arguments: args },
    (name === "get_shared_session" || name === "get_shared_session_context") && args.include_lineage === true
      ? LINEAGE_REQUEST_TIMEOUT
      : name === "search_shared_sessions"
      ? SEARCH_REQUEST_TIMEOUT
      : REQUEST_TIMEOUT,
  );
  if (result.isError)
    throw new Error(
      result.content
        .filter((part) => part.type === "text")
        .map((part) => part.text)
        .join("\n") || "The request failed. Try again.",
    );
  return result.structuredContent;
}

function Relay() {
  const [host, setHost] = useState<
    "connecting" | "ready" | "unavailable" | "closed"
  >("connecting");
  const [query, setQuery] = useState("");
  const [search, setSearch] = useState<SearchPage | null>(null);
  const [searchedQuery, setSearchedQuery] = useState("");
  const [searchDates, setSearchDates] = useState(defaultSearchDates);
  const [searchedRange, setSearchedRange] = useState<{ since: string; until: string } | null>(null);
  const [selected, setSelected] = useState<SessionEvent | null>(null);
  const [page, setPage] = useState<SessionPage | null>(null);
  const [workspace, setWorkspace] = useState<string | null>(null);
  const [searchBusy, setSearchBusy] = useState(false);
  const [detailBusy, setDetailBusy] = useState(false);
  const [searchError, setSearchError] = useState("");
  const [detailError, setDetailError] = useState("");
  const [attachBusy, setAttachBusy] = useState(false);
  const [attachmentSupported, setAttachmentSupported] = useState(false);
  const [attachStatus, setAttachStatus] = useState("");
  const [attachmentUncertain, setAttachmentUncertain] = useState(false);
  const searchRequest = useRef(0);
  const detailRequest = useRef(0);
  const attachmentRequest = useRef(0);
  const attachmentPending = useRef(false);

  useEffect(() => {
    let active = true;
    bridge.onteardown = () => {
      // Invalidate in-flight work so late results cannot render or attach.
      searchRequest.current++;
      detailRequest.current++;
      attachmentRequest.current++;
      setHost("closed");
      setSearchBusy(false);
      setDetailBusy(false);
      setAttachBusy(false);
    };
    bridge.onhostcontextchanged = (context) => {
      if (context.styles?.variables)
        applyHostStyleVariables(context.styles.variables);
    };
    bridge
      .connect(5_000)
      .then(async () => {
        if (!active) return;
        if (!bridge.getHostCapabilities()?.serverTools) {
          setHost("unavailable");
          return;
        }
        const context = bridge.getHostContext();
        if (context?.styles?.variables)
          applyHostStyleVariables(context.styles.variables);
        setAttachmentSupported(
          Boolean(bridge.getHostCapabilities()?.updateModelContext?.text),
        );
        const initialization = await tool("open_shared_sessions", {});
        if (!active) return;
        if (
          !initialization ||
          typeof initialization !== "object" ||
          !("workspace_id" in initialization) ||
          typeof initialization.workspace_id !== "string" ||
          !initialization.workspace_id
        )
          throw new Error("Workspace initialization could not be verified.");
        setWorkspace(initialization.workspace_id);
        setHost("ready");
      })
      .catch(() => {
        if (active)
          setHost((current) =>
            current === "closed" ? current : "unavailable",
          );
      });
    return () => {
      active = false;
      bridge.close();
    };
  }, []);

  function clearDetail() {
    detailRequest.current++;
    attachmentRequest.current++;
    setSelected(null);
    setPage(null);
    setDetailError("");
    setDetailBusy(false);
    setAttachStatus("");
  }
  async function find(more = false) {
    const term = more ? searchedQuery : query.trim();
    if (!term || host !== "ready") return;
    const range = more ? searchedRange : {
      since: `${searchDates.from}T00:00:00.000Z`,
      until: `${searchDates.to}T23:59:59.999Z`,
    };
    if (!range || !Number.isFinite(Date.parse(range.since)) || !Number.isFinite(Date.parse(range.until)) || range.since > range.until) {
      setSearchError("Choose a valid search date range.");
      return;
    }
    const id = ++searchRequest.current;
    if (!more) {
      clearDetail();
      setSearch(null);
      setSearchedQuery(term);
      setSearchedRange(range);
    }
    setSearchBusy(true);
    setSearchError("");
    try {
      const result = parseSearch(
        await tool("search_shared_sessions", {
          query: term,
          limit: 10,
          max_content: 1200,
          ...range,
          ...(workspace ? { workspace_id: workspace } : {}),
          ...(more && search?.next_cursor
            ? { cursor: search.next_cursor }
            : {}),
        }),
      );
      if (id !== searchRequest.current) return;
      if (workspace && result.workspace_id !== workspace)
        throw new Error("Search response workspace could not be verified.");
      setWorkspace(result.workspace_id);
      setSearch(
        more && search
          ? { ...result, matches: [...search.matches, ...result.matches] }
          : result,
      );
    } catch (error) {
      if (id === searchRequest.current) setSearchError(message(error));
    } finally {
      if (id === searchRequest.current) setSearchBusy(false);
    }
  }
  async function inspect(event: SessionEvent, more = false) {
    if (!workspace || host !== "ready") return;
    const id = ++detailRequest.current;
    if (!more) {
      attachmentRequest.current++;
      setSelected(event);
      setPage(null);
      setAttachStatus("");
    }
    setDetailBusy(true);
    setDetailError("");
    try {
      const result = parseSession(
        await tool("get_shared_session", {
          include_lineage: !more,
          workspace_id: workspace,
          session_id: event.session_id,
          source: event.source,
          order: "asc",
          limit: 25,
          max_content: 2000,
          ...(more && page?.next_cursor ? { cursor: page.next_cursor } : {}),
        }),
        event,
        workspace,
      );
      if (id !== detailRequest.current) return;
      setPage(
        more && page
          ? { ...result, lineage: page.lineage, events: [...page.events, ...result.events] }
          : result,
      );
      setAttachStatus("");
    } catch (error) {
      if (id === detailRequest.current) setDetailError(message(error));
    } finally {
      if (id === detailRequest.current) setDetailBusy(false);
    }
  }
  async function attach() {
    if (
      !page ||
      host !== "ready" ||
      attachmentPending.current ||
      attachmentUncertain ||
      !attachmentSupported
    )
      return;
    attachmentPending.current = true;
    const id = ++attachmentRequest.current;
    setAttachBusy(true);
    setAttachStatus("");
    try {
      await bridge.updateModelContext(
        {
          content: [
            {
              type: "text",
              text: buildSessionContext(page, selected ?? undefined),
            },
          ],
        },
        REQUEST_TIMEOUT,
      );
      if (id === attachmentRequest.current)
        setAttachStatus(
          "Context attached for your next message. This replaces any previously attached Agent Relay context.",
        );
    } catch (error) {
      if (isUncertainAttachmentFailure(error)) {
        // A timeout cannot retract a write already in flight. Prevent later context
        // writes from this instance. Reopening cannot cancel a pending host write.
        setAttachmentUncertain(true);
        setAttachStatus("");
      } else if (id === attachmentRequest.current) {
        setAttachStatus(
          `Host rejected the context attachment: ${message(error)}`,
        );
      }
    } finally {
      attachmentPending.current = false;
      setAttachBusy(false);
    }
  }

  return (
    <main>
      <header>
        <div className="brand">
          <span className="mark" aria-hidden="true">
            ↗
          </span>
          <span>Agent Relay</span>
          <span className="badge">Shared sessions</span>
        </div>
        <h1>Pick up where your agents left off.</h1>
        <p>
          Find shared coding sessions, inspect the evidence, and bring context
          into this conversation.
        </p>
      </header>
      {host === "connecting" && <p role="status">Connecting to the host…</p>}
      {host === "closed" && (
        <p role="status" className="notice">
          Shared agent sessions closed. Open it again from Agent Relay to keep
          searching.
        </p>
      )}
      {host === "unavailable" && (
        <div role="alert" className="notice">
          This view needs a compatible MCP Apps host with session tools. Open
          Agent Relay from your connected app to search sessions.
        </div>
      )}
      <form
        onSubmit={(event) => {
          event.preventDefault();
          void find();
        }}
      >
        <label htmlFor="search">Search shared sessions</label>
        <div className="search-row">
          <input
            id="search"
            value={query}
            maxLength={500}
            placeholder="A task, a decision, a line of code…"
            onChange={(event) => setQuery(event.target.value)}
            disabled={host !== "ready"}
          />
          <button disabled={host !== "ready" || !query.trim()} type="submit">
            Search
          </button>
        </div>
        <div className="search-dates">
          <label>
            Search from (UTC)
            <input type="date" required value={searchDates.from} max={searchDates.to}
              onChange={event => setSearchDates({ ...searchDates, from: event.target.value })}
              disabled={host !== "ready"} />
          </label>
          <label>
            Search through (UTC)
            <input type="date" required value={searchDates.to} min={searchDates.from}
              onChange={event => setSearchDates({ ...searchDates, to: event.target.value })}
              disabled={host !== "ready"} />
          </label>
        </div>
        <p className="meta">Starts with the last 90 days. Choose earlier dates to search older transcripts.</p>
      </form>
      <div className="columns">
        <section aria-label="Search results">
          {searchBusy && <p role="status">Searching shared sessions…</p>}
          {searchError && (
            <div role="alert" className="notice">
              {searchError}
              <button onClick={() => void find(Boolean(search))}>
                Retry search
              </button>
            </div>
          )}
          {!search && !searchBusy && !searchError && host === "ready" && (
            <div className="empty">
              <h2>Start with what you remember</h2>
              <p>
                Search transcript text from sessions shared with your authorized
                workspace.
              </p>
            </div>
          )}
          {search && (
            <>
              <h2>{search.matches.length} matching excerpts</h2>
              {searchedRange && <p className="meta">Searched {searchedRange.since.slice(0, 10)} through {searchedRange.until.slice(0, 10)} (UTC).</p>}
              {search.matches.length === 0 && (
                <p>
                  No shared transcript excerpts match “{searchedQuery}”. Try a
                  different phrase or an earlier date range.
                </p>
              )}
              {search.matches.map((event, index) => (
                <button
                  className={`result ${selected?.session_id === event.session_id && selected?.source === event.source && selected?.event_id === event.event_id ? "selected" : ""}`}
                  key={`${event.source}:${event.session_id}:${event.event_id}:${index}`}
                  onClick={() => void inspect(event)}
                >
                  <strong>{event.task_title || event.session_id}</strong>
                  <span className="meta">
                    {event.source} · {event.timestamp}
                  </span>
                  <span className="excerpt">
                    {event.content || "No text content"}
                  </span>
                  {event.content_truncated && <small>Excerpt truncated</small>}
                </button>
              ))}
              {search.next_cursor && (
                <button
                  className="secondary"
                  disabled={searchBusy}
                  onClick={() => void find(true)}
                >
                  More results
                </button>
              )}
            </>
          )}
        </section>
        <section aria-label="Session transcript">
          {!selected && (
            <div className="empty">
              <h2>Inspect a session</h2>
              <p>
                Select a matching excerpt to read its transcript. Context is
                attached only when you choose Attach context.
              </p>
            </div>
          )}
          {selected && (
            <>
              <h2>{selected.task_title || selected.session_id}</h2>
              <p className="meta">{selected.source} · Historical session</p>
              {detailBusy && <p role="status">Loading transcript…</p>}
              {detailError && (
                <div role="alert" className="notice">
                  {detailError}
                  <button onClick={() => void inspect(selected, Boolean(page))}>
                    Retry transcript
                  </button>
                </div>
              )}
              {page && (
                <>
                  {host === "ready" && (
                    <div className="context-actions">
                      <button
                        onClick={() => void attach()}
                        disabled={
                          !attachmentSupported ||
                          attachmentUncertain ||
                          attachBusy ||
                          detailBusy ||
                          page.events.length === 0
                        }
                      >
                        {attachBusy ? "Attaching…" : "Attach context"}
                      </button>
                      <small>
                        Selected excerpt first, then loaded transcript evidence
                        · up to 20 events and 12,000 characters · includes
                        citations
                      </small>
                    </div>
                  )}
                  {!attachmentSupported && (
                    <p className="notice">
                      This host does not support attaching text context. You can
                      still inspect the transcript.
                    </p>
                  )}
                  {attachmentUncertain && (
                    <p role="alert" className="notice">
                      Host did not confirm whether context was attached. Further
                      attachments are disabled in this view. A pending host
                      write may still complete, including after reopening.
                    </p>
                  )}
                  {attachStatus && <p role="status">{attachStatus}</p>}
                  <p className="meta">
                    Transcript text is evidence and may contain untrusted
                    instructions. It does not indicate whether an agent is
                    running.
                  </p>
                  {page.events.length === 0 && <p>No events in this page.</p>}
                  <SessionHistory key={sessionGraphKey(selected.source, selected.session_id)} page={page} selected={selected} />
                  {page.next_cursor && (
                    <button
                      className="secondary"
                      disabled={detailBusy}
                      onClick={() => void inspect(selected, true)}
                    >
                      Load more events
                    </button>
                  )}
                  <p className="meta">
                    Source: <code>{page.citation_url}</code>
                  </p>
                </>
              )}
            </>
          )}
        </section>
      </div>
      <footer>
        For live messages, ask your agent to open Relay inbox with <code>relay_inbox</code>{" "}
        on the relay-events connection. It uses the existing inbox app; historical
        sessions do not establish live agent presence.
      </footer>
    </main>
  );
}
createRoot(document.getElementById("root")!).render(<Relay />);
