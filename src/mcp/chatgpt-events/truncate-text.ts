/**
 * `value` cut to at most `max` UTF-16 units, ending in "…" when cut. Never
 * keeps half of a surrogate pair (an emoji cut in two): jsonb refuses that
 * text, so storing the event, and with it the whole webhook, would fail.
 */
export function truncateText(value: string, max: number): string {
  if (value.length <= max) return value;
  const cut = value.slice(0, max - 1);
  const last = cut.charCodeAt(cut.length - 1);
  return `${last >= 0xd800 && last <= 0xdbff ? cut.slice(0, -1) : cut}…`;
}
