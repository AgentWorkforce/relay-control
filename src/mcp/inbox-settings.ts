/** Self-host events currently expose no sender allowlist or pause setting. */
export type EventsSettings = { allowedSenders: "any" | "allowlist"; senderAllowlist: string; deliveryPaused: boolean; noteEveryMessage: boolean };
export function allowedSenderNames(settings: EventsSettings): string[] | null {
  return settings.allowedSenders === "any" ? null : [...new Set(settings.senderAllowlist.split(/[\s,]+/).map(name => name.replace(/^@/, "")).filter(Boolean))];
}
export function senderAllowed(settings: EventsSettings, sender: string | null): boolean {
  const names = allowedSenderNames(settings);
  return names === null || (sender !== null && names.includes(sender));
}
export function truncateText(text: string, length: number): string { return text.length <= length ? text : text.slice(0, length - 1) + "…"; }
