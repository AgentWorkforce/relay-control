import { redactShareText } from "./sessions/share-egress.js";

/** A deliberately conservative name for a public invitation viewed without sign-in. */
export const PUBLIC_PERSON_LABEL = "An Agent Relay user";

const hidden = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/gu;

export function publicDisplayName(name: string | null | undefined, email: string | null | undefined): string {
  if (!name || !email) return PUBLIC_PERSON_LABEL;
  const candidate = name.normalize("NFKC").replace(hidden, "").trim();
  if (!candidate) return PUBLIC_PERSON_LABEL;
  const at = email.indexOf("@");
  if (at < 1) return PUBLIC_PERSON_LABEL;
  const emailLocalPart = email.slice(0, at).normalize("NFKC").toLowerCase();
  const folded = candidate.toLowerCase();
  if (!emailLocalPart || folded === email.normalize("NFKC").toLowerCase() ||
      folded === emailLocalPart || candidate.includes("@")) return PUBLIC_PERSON_LABEL;
  if (redactShareText(candidate) !== candidate) return PUBLIC_PERSON_LABEL;
  const publicName = [...candidate].slice(0, 60).join("").trimEnd();
  if (!publicName || publicName.toLowerCase() === emailLocalPart) return PUBLIC_PERSON_LABEL;
  return publicName;
}
