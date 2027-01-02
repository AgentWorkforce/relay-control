/** Operator-selected partner workspaces. Empty means nobody, never everyone. */
export function assistantPartnerWorkspaces(value: string | undefined): string[] {
  if (!value?.trim()) return [];
  const ids = value.split(",").map(id => id.trim().toLowerCase());
  if (ids.some(id => !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(id))) {
    throw new Error("SELFHOST_ASSISTANT_PARTNER_WORKSPACES must be comma-separated workspace UUIDs");
  }
  return [...new Set(ids)];
}
