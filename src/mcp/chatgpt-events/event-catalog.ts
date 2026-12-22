/**
 * The provider events this server knows, as data. A new provider event is a new entry here, not new code.
 *
 * TODO(#587): replace this copy with `MCP_EVENT_CATALOG` and `MCP_EVENT_CATALOG_VERSION` from a pinned
 * `@relayfile/adapter-core/mcp-events` once a published version carries `filters`. Until then
 * test/mcp-event-catalog.test.ts compares the two as soon as that package is installed.
 * Copied from AgentWorkforce/relayfile-adapters#344 at 19e70b69; rules agreed in relay-control#581.
 */

type Scalar = string | number | boolean;

/** How one subscription argument is compared with an event's fields. */
export type EventFilterRule = {
  argument: string;
  /** A stored argument used instead of this one when present: the id a name was resolved to. */
  resolved?: string;
  /** Matches when any of these fields does. */
  fields: readonly string[];
  /** `prefix`: the field starts with the argument. Default `equals`. */
  match?: "equals" | "prefix";
  /** For a list field: `any` of the subscribed values is present. The only mode there is. */
  mode?: "any";
  /** Applied in order to both sides. */
  normalize?: readonly ("trim" | "strip-hash" | "lowercase")[];
  /** Without this argument the subscription matches nothing. */
  required?: true;
  /** Used when the subscription has no such argument. */
  default?: readonly Scalar[];
  /** A field value that also counts as others: a merged pull request is also closed. */
  aliases?: Readonly<Record<string, readonly string[]>>;
};

type Fields = Readonly<Record<string, unknown>>;
export type EventCatalogEntry = {
  name: string;
  providerId: string;
  filters: readonly EventFilterRule[];
  /** Boolean fields a repeat of the event may raise from false to true. */
  upgradable?: readonly string[];
  /** Replaces `filters` for a case the rules cannot express. Prefer this to growing the rules. */
  matches?: (args: Fields, fields: Fields) => boolean;
};
export type EventCatalog = { version: string; events: readonly EventCatalogEntry[] };

const REPO: EventFilterRule = { argument: "repo", fields: ["repo"], normalize: ["lowercase"], required: true };

export const EVENT_CATALOG: EventCatalog = {
  version: "vendored-19e70b69",
  events: [
    { name: "github.branch", providerId: "github", filters: [
      REPO,
      { argument: "branch", fields: ["branch"] },
      { argument: "branchPrefix", fields: ["branch"], match: "prefix" },
      { argument: "actions", fields: ["action"], default: ["created"] },
    ] },
    { name: "github.issue", providerId: "github", filters: [
      REPO,
      { argument: "issueNumber", fields: ["issueNumber"] },
      { argument: "actions", fields: ["action"] },
      // `label` is the one just removed, so an unlabeled event still matches it.
      { argument: "labels", fields: ["labels", "label"], mode: "any", normalize: ["lowercase"] },
    ] },
    { name: "github.pull_request", providerId: "github", filters: [
      REPO,
      { argument: "pullNumber", fields: ["pullNumber"] },
      { argument: "events", fields: ["event"] },
      { argument: "actions", fields: ["action"], aliases: { merged: ["closed"] } },
    ] },
    { name: "slack.message.created", providerId: "slack", upgradable: ["mention"], filters: [
      // The channel id only: a name can change, and Slack does not send it.
      { argument: "channel", resolved: "channelId", fields: ["channel"], normalize: ["trim", "strip-hash", "lowercase"], required: true },
      { argument: "mention", fields: ["mention"] },
      { argument: "connectionId", fields: ["connectionId"] },
    ] },
  ],
};

export function catalogEvent(name: string, catalog: EventCatalog = EVENT_CATALOG): EventCatalogEntry | undefined {
  return catalog.events.find(event => event.name === name);
}

/**
 * The publisher enforces the same limits. An event over one is refused, never cut: a cut field could change what matches.
 * The exception is a long string no filter reads, which `omitLongFields` leaves out.
 */
export const EVENT_LIMITS = {
  fieldKeys: 32, fieldsBytes: 8 * 1024, stringBytes: 1024, listItems: 128, listItemBytes: 256, detailBytes: 64 * 1024,
} as const;

const bytes = (value: unknown) => Buffer.byteLength(typeof value === "string" ? value : JSON.stringify(value));

const longString = (value: unknown) => typeof value === "string" && bytes(value) > EVENT_LIMITS.stringBytes;

/**
 * The fields without any over-length string that no filter rule reads, and whether one was left out. Such a field must
 * not cost subscribers the event, and a cut URL would be a wrong URL. An entry with its own `matches` keeps every field,
 * because what it reads is unknown.
 */
export function omitLongFields({ filters, matches }: Pick<EventCatalogEntry, "filters" | "matches">, fields: Fields): { fields: Fields; truncated: boolean } {
  const kept = Object.entries(fields).filter(([key, value]) =>
    matches || !longString(value) || filters.some(rule => rule.fields.includes(key)));
  return { fields: Object.fromEntries(kept), truncated: kept.length < Object.keys(fields).length };
}

/** The limit an event's fields exceed, or null. */
export function exceededFieldLimit(fields: Fields): string | null {
  const values = Object.values(fields);
  const lists = values.filter(value => Array.isArray(value));
  if (values.length > EVENT_LIMITS.fieldKeys) return `fields: ${EVENT_LIMITS.fieldKeys} keys`;
  if (values.some(longString)) return `fields: ${EVENT_LIMITS.stringBytes} bytes per string`;
  if (lists.some(list => list.length > EVENT_LIMITS.listItems)) return `fields: ${EVENT_LIMITS.listItems} items per list`;
  if (lists.some(list => list.some(item => bytes(item) > EVENT_LIMITS.listItemBytes))) return `fields: ${EVENT_LIMITS.listItemBytes} bytes per list item`;
  return bytes(fields) > EVENT_LIMITS.fieldsBytes ? `fields: ${EVENT_LIMITS.fieldsBytes} bytes` : null;
}

/**
 * The limit the fields exceed whatever the filter rules say, or null. It leaves the length of a string to
 * `exceededFieldLimit`, and does not count an over-length one in the total: that field is later left out or refused.
 */
export const exceededFixedLimit = (fields: Fields): string | null =>
  exceededFieldLimit(Object.keys(fields).length > EVENT_LIMITS.fieldKeys ? fields
    : Object.fromEntries(Object.entries(fields).filter(([, value]) => !longString(value))));

/** The limit an event's detail exceeds, or null. */
export const exceededDetailLimit = (detail: Fields | undefined): string | null =>
  detail && bytes(detail) > EVENT_LIMITS.detailBytes ? `detail: ${EVENT_LIMITS.detailBytes} bytes` : null;

const NORMALIZERS = {
  trim: (value: string) => value.trim(),
  "strip-hash": (value: string) => value.replace(/^#/, ""),
  lowercase: (value: string) => value.toLowerCase(),
};

const own = (record: Fields, key: string) => Object.hasOwn(record, key) ? record[key] : undefined;

/** A value or list of values, normalized. Empty strings are dropped: a blank name matches nothing. */
function scalars(value: unknown, rule: EventFilterRule): Scalar[] {
  return (Array.isArray(value) ? value : [value])
    .filter((item): item is Scalar => ["string", "number", "boolean"].includes(typeof item))
    .map(item => typeof item === "string"
      ? (rule.normalize ?? []).reduce((text, step) => NORMALIZERS[step](text), item) : item)
    .filter(item => item !== "");
}

/** Whether stored subscription arguments select an event. An argument no rule covers matches nothing. */
export function matchesEvent({ filters, matches }: Pick<EventCatalogEntry, "filters" | "matches">, args: Fields, fields: Fields): boolean {
  if (matches) return matches(args, fields);
  if (Object.keys(args).some(key => !filters.some(rule => rule.argument === key || rule.resolved === key))) return false;
  return filters.every(rule => {
    const argument = (rule.resolved && own(args, rule.resolved)) ?? own(args, rule.argument) ?? rule.default;
    if (argument === undefined) return !rule.required;
    const wanted = scalars(argument, rule);
    const actual = rule.fields.flatMap(field => scalars(own(fields, field), rule))
      .flatMap(value => [value, ...(typeof value === "string" ? own(rule.aliases ?? {}, value) as string[] | undefined ?? [] : [])]);
    return actual.some(value => wanted.some(want => rule.match === "prefix"
      ? typeof value === "string" && typeof want === "string" && value.startsWith(want) : value === want));
  });
}
