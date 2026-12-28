import { useState } from "react";
import {
  SESSION_GRAPH_RELATIONSHIPS,
  sessionGraphKey,
} from "./contracts";
import type { SessionEvent, SessionPage, SessionLineage } from "./contracts";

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

/** A finite tree projection of a graph: shared descendants and cycles use references. */
export type LineageBranch = { sessionId: string; edge?: SessionLineage["relationships"][number]; reference: boolean; children: LineageBranch[] };
export function lineageForest(lineage: SessionLineage): LineageBranch[] {
  const seen = new Set<string>();
  const walk = (sessionId: string, edge?: SessionLineage["relationships"][number]): ReturnType<typeof lineageForest>[number] => {
    const reference = seen.has(sessionId);
    seen.add(sessionId);
    return {sessionId, edge, reference, children: reference ? [] : lineage.relationships
      .filter(item => item.parent_session_id === sessionId)
      .map(item => walk(item.child_session_id, item))};
  };
  const roots = lineage.nodes.filter(node => !lineage.relationships.some(edge => edge.child_session_id === node.session_id));
  const forest = roots.map(node => walk(node.session_id));
  for (const node of lineage.nodes) if (!seen.has(node.session_id)) forest.push(walk(node.session_id));
  return forest;
}

function LineageTree({page, selected}: {page: SessionPage; selected: SessionEvent}) {
  const lineage = page.lineage;
  const render = (nodes: ReturnType<typeof lineageForest>) => <ul className="session-tree">
    {nodes.map((node, index) => <li key={`${node.sessionId}:${index}`} data-session-key={sessionGraphKey(selected.source, node.sessionId)}>
      {node.edge && <span>{node.edge.relationship} → </span>}
      <strong>{node.sessionId === page.session_id ? selected.task_title || node.sessionId : node.sessionId}</strong>
      {node.reference && <span> · reference (already shown)</span>}
      {node.edge?.spawned_at && <time dateTime={node.edge.spawned_at}> · {node.edge.spawned_at}</time>}
      {node.edge?.tool_use_id && <p className="meta">Replay tool ID: {node.edge.tool_use_id}</p>}
      {node.edge?.evidence_ref && <p className="meta">Recorded evidence: {node.edge.evidence_ref}</p>}
      {node.children.length > 0 && render(node.children)}
    </li>)}
  </ul>;
  return <section aria-label="Session SDLC tree">
    <h3>Recorded session relationships</h3>
    {lineage && lineage.coverage !== "unavailable" ? render(lineageForest(lineage)) : <ul className="session-tree" aria-label="Known sessions">
      <li data-session-key={sessionGraphKey(selected.source, page.session_id)}><strong>{selected.task_title || page.session_id}</strong></li>
    </ul>}
    <p role="status">{!lineage || lineage.coverage === "unavailable"
      ? "Relationship coverage unavailable. This single session is not a complete SDLC tree."
      : lineage.coverage === "partial"
        ? "Partial lineage coverage. Some catalog relationships could not be verified or exceed the read limits."
        : lineage.relationships.length === 0
          ? "Complete authorized catalog coverage. No recorded relationships."
          : "Complete authorized catalog lineage. All recorded relationships in this connected tree were verified."}</p>
    <p className="meta">{selected.source} · Historical sessions. Relationship types: {SESSION_GRAPH_RELATIONSHIPS.filter(value => value !== "unknown").join(", ")}.
      {" "}No relationships are inferred from transcript text.</p>
  </section>;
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
            {event.tool_use_id && <p className="meta">Replay tool ID: {event.tool_use_id}</p>}
            <pre>{event.content || "(No text content)"}</pre>
            {event.content_truncated && <small>Source excerpt truncated</small>}
          </article>
        </li>)}
      </ol>
    </section> : <LineageTree page={page} selected={selected} />}
  </>;
}
