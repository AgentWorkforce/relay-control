/** Leave complete Unicode code points and remove text PostgreSQL JSONB cannot represent. */
export function jsonbText(text: string): string {
  return text.replace(/[\u0000\p{Surrogate}]/gu, "\uFFFD");
}

export function truncateEventText(text: string, max: number, suffix = ""): string {
  const characters = Array.from(jsonbText(text));
  return characters.length <= max ? characters.join("") : characters.slice(0, max - suffix.length).join("") + suffix;
}

export function jsonbEventFields(fields: Record<string, unknown>): Record<string, unknown> {
  // Provider detail can contain nested text fields. The event formats use fixed keys.
  return JSON.parse(JSON.stringify(fields, (_key, value: unknown) => typeof value === "string" ? jsonbText(value) : value));
}
