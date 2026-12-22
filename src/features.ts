/**
 * Optional components an installation serves, chosen by the operator with
 * SELFHOST_FEATURES (comma list). Unset selects DEFAULT_FEATURES (the owner-only
 * usage pages); an explicit list, including an empty one, is exact. Read once
 * at startup. Everything else is core and always on.
 */
export const FEATURES = ["flows", "relayfile", "chief", "usage", "launch", "usage_people", "events_shim", "teams", "connect", "assistants"] as const;
export type Feature = (typeof FEATURES)[number];
export type SelectedFeatures = Record<Feature, boolean>;

export const NO_FEATURES: SelectedFeatures = {
  flows: false, relayfile: false, chief: false, usage: false, launch: false, usage_people: false, events_shim: false, teams: false, connect: false, assistants: false,
};

/** Selected when SELFHOST_FEATURES is unset. Set it (to "" for none) to choose otherwise. */
export const DEFAULT_FEATURES: SelectedFeatures = { ...NO_FEATURES, usage: true, usage_people: true };

/** An unknown name is a startup configuration error. */
export function loadSelectedFeatures(env: Record<string, string | undefined> = process.env): SelectedFeatures {
  if (env.SELFHOST_FEATURES === undefined) return { ...DEFAULT_FEATURES };
  const selected = { ...NO_FEATURES };
  for (const name of env.SELFHOST_FEATURES.split(",").map((v) => v.trim().toLowerCase()).filter(Boolean)) {
    if (!(FEATURES as readonly string[]).includes(name)) {
      throw new Error(`SELFHOST_FEATURES names unknown feature "${name}" (expected ${FEATURES.join(", ")})`);
    }
    selected[name as Feature] = true;
  }
  return selected;
}

const DISPLAY: Record<Feature, string> = {
  flows: "Flows", relayfile: "Relayfile", chief: "Chief", usage: "Usage", launch: "Agent launch", usage_people: "Usage people", events_shim: "Events shim", teams: "Teams", connect: "Relay Connect", assistants: "Personal assistant API",
};

/** Independent default-off Share gate; only the literal value true enables it. */
export function sessionSharesEnabled(env: Record<string, string | undefined> = process.env): boolean {
  return env.SESSION_SHARES_ENABLED === "true";
}

/** A 403 refusal for a feature route: `{ error, message, feature }`. */
export class FeatureRefusedError extends Error {
  readonly status = 403;
  readonly code = "feature_not_enabled";
  constructor(readonly feature: Feature) {
    super(`${DISPLAY[feature]} is not enabled on this installation.`);
  }
}

/** Throws the feature refusal unless `feature` is selected. */
export function requireSelected(selected: SelectedFeatures, feature: Feature): void {
  if (!selected[feature]) throw new FeatureRefusedError(feature);
}

/**
 * Wraps a credential verifier owned by `feature` (the Flows worker hook the
 * admin runtime routes accept) so a verified credential is refused with the
 * feature code while the feature is off. Unknown credentials still fall
 * through as null (401).
 */
export function gateCredentialVerifier<A extends unknown[], T>(
  verifier: (...args: A) => Promise<T | null>,
  selected: SelectedFeatures,
  feature: Feature,
): (...args: A) => Promise<T | null> {
  return async (...args) => {
    const verified = await verifier(...args);
    if (verified) requireSelected(selected, feature);
    return verified;
  };
}
