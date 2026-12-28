import { useState } from "react";
import {
  SESSION_GRAPH_RELATIONSHIPS,
  sessionGraphKey,
} from "./contracts";
import type { SessionEvent, SessionPage } from "./contracts";

/** Invalid times sort last; ties preserve server order. Filtering keeps evidence intact. */
export function timelineEvents(
  events: SessionEvent[],
  kind: string,
): SessionEvent[] {
  return events
    .filter(event => !kind || event.kind === kind)
    .sort((a, b) => {
      const aTime = Date.parse(a.timestamp);
      const bTime = Date.parse(b.timestamp);
      return ((Number.isFinite(aTime) ? aTime : Infinity) -
        (Number.isFinite(bTime) ? bTime : Infinity)) || 0;
    });
}

export function SessionHistory({ page, selected }: {
  page: SessionPage;
  selected: SessionEvent;
}) {
  const [view, setView] = useState<"timeline" | "sdlc">("timeline");
  const [kind, setKind] = useState("");
  const shown = timelineEvents(page.events, kind);
  const selectedLoaded = page.events.some(event => event.event_id === selected.event_id);
  const selectedShown = shown.some(event => event.event_id === selected.event_id);
  return <>
    <div className="history-views" role="group" aria-label="History view">
      <button className="secondary" aria-pressed={view === "timeline"}
        onClick={() => setView("timeline")}>Timeline</button>
      <button className="secondary" aria-pressed={view === "sdlc"}
        onClick={() => setView("sdlc")}>SDLC tree</button>
    </div>
    {view === "timeline" ? <section aria-label="Session timeline">
      <label htmlFor="event-kind">Event kind</label>
      <select id="event-kind" value={kind} onChange={event => setKind(event.target.value)}>
        <option value="">All event kinds</option>
        {[...new Set(page.events.map(event => event.kind))].sort().map(value => (
          <option key={value}>{value}</option>
        ))}
      </select>
      <p className="meta">
        {shown.length} of {page.events.length} loaded events · oldest first
        {page.next_cursor ? " · more history available" : " · end of loaded history"}
      </p>
      {!selectedLoaded && <p className="meta">
        Selected excerpt is not in the loaded history yet.
        {page.next_cursor && " Load more events to find it."}
      </p>}
      {selectedLoaded && !selectedShown && <p className="meta">
        Selected excerpt is hidden by the event-kind filter.
      </p>}
      {shown.some(event => !Number.isFinite(Date.parse(event.timestamp))) && (
        <p className="meta">Unrecognized timestamps are shown last in server order.</p>
      )}
      {shown.length === 0 && <p>No loaded events match this filter.</p>}
      <ol className="timeline">
        {shown.map((event, index) => <li key={`${event.event_id}:${index}`}>
          <article className="event">
            <div className="meta">
              <time dateTime={event.timestamp}>{event.timestamp}</time>
              {" · "}{event.actor_name || event.kind} · {event.kind}
              {event.event_id === selected.event_id && (
                <strong> · Selected excerpt</strong>
              )}
            </div>
            <pre>{event.content || "(No text content)"}</pre>
            {event.content_truncated && <small>Source excerpt truncated</small>}
          </article>
        </li>)}
      </ol>
    </section> : <section aria-label="Session SDLC tree">
      <h3>Recorded session relationships</h3>
      <ul className="session-tree" aria-label="Known sessions">
        <li data-session-key={sessionGraphKey(selected.source, page.session_id)}>
          <strong>{selected.task_title || page.session_id}</strong>
          <p className="meta">{selected.source} · {page.session_id} · Historical session</p>
        </li>
      </ul>
      <p role="status">
        Relationship coverage unavailable. This transcript read does not include
        parent or child relationships; this single session is not a complete SDLC tree.
      </p>
      <p className="meta">
        Relationship types: {SESSION_GRAPH_RELATIONSHIPS.filter(value => value !== "unknown").join(", ")}.
        {" "}No relationships are inferred from transcript text.
      </p>
      <p className="meta">
        Open the session citation in the Cloud dashboard to inspect its recorded relationship graph.
      </p>
    </section>}
  </>;
}
