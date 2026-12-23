export const PROVIDER_MANAGEMENT_PROFILE_PARAM = "tool_profile";
export const PROVIDER_MANAGEMENT_PROFILE_VALUE = "provider-management";
export const PROVIDER_MANAGEMENT_PROFILE = `${PROVIDER_MANAGEMENT_PROFILE_PARAM}=${PROVIDER_MANAGEMENT_PROFILE_VALUE}`;

export function hasProviderManagementProfile(url: URL): boolean {
  const profiles = url.searchParams.getAll(PROVIDER_MANAGEMENT_PROFILE_PARAM);
  return profiles.length === 1 && profiles[0] === PROVIDER_MANAGEMENT_PROFILE_VALUE;
}
