import { foreignSessionIds, projectShareEvent } from "./share-egress.js";

/**
 * The few words of a shared session that people without an account may read.
 * Everything here errs towards showing less: an event that is not clearly a
 * person's or the assistant's own text is left out, and references to files,
 * links and identifiers inside the text are hidden.
 */
export type SharePreviewMessage = { role: "user" | "assistant"; text: string };

export const PREVIEW_MAX_MESSAGES = 3;
export const PREVIEW_MAX_CHARACTERS = 1_500;
const MESSAGE_MAX_CHARACTERS = 700;
/** Only this much of one redacted message is cleaned; far more than can be shown. */
const CLEANED_CHARACTERS = 20_000;
const HIDDEN = "[hidden]";

type RawEvent = Record<string, unknown>;

/** Text that a harness or another agent put in the person's place. */
const INJECTED = /^(?:<|#+\s*(?:AGENTS|CLAUDE|GEMINI)\.md\b|caveat:|\[(?:via agent relay|request interrupted|image)\b|this session is being continued\b|base directory for this skill\b|contents of \/)/i;
/** The first thing that looks like a tag ends the readable part: wrappers hold injected context. */
const TAG = /<[/!?]?[A-Za-z][^<>]{0,500}>/;
const PLAIN_WORDS = /^(?:and\/or|either\/or|n\/a|w\/o?|(?:[A-Za-z]\.)+[A-Za-z]\.?)$/i;
const NAMED_FILES = /^(?:dockerfile|makefile|gemfile|procfile|rakefile|codeowners|license|readme|changelog|id_(?:rsa|dsa|ecdsa|ed25519))$/i;
const FILE_NAME = /(?:^|[^\s])\.[\p{L}_][\p{L}\p{N}_-]{0,30}(?=$|[^\p{L}\p{N}_-])/u;

function refersToSomething(word: string): boolean {
  if (!word || PLAIN_WORDS.test(word)) return false;
  return /[\\/@]/.test(word) || word.length > 40 || NAMED_FILES.test(word) || FILE_NAME.test(word) ||
    /\p{N}{5,}/u.test(word) || /^#\p{N}/u.test(word) || /\p{Lu}{2,}-\p{N}/u.test(word) ||
    /^\d{1,3}(?:\.\d{1,3}){3}/.test(word) ||
    (word.length >= 7 && /\p{N}/u.test(word) && /\p{L}/u.test(word));
}

function hideReferences(text: string): string {
  // A quoted or code span with one reference in it may be a path with spaces.
  const spans = text.replace(/`[^`\n]{1,300}`|"[^"\n]{1,300}"|\u201c[^\u201d\n]{1,300}\u201d/g, span =>
    span.slice(1, -1).split(/\s+/).some(word => refersToSomething(bare(word))) ? HIDDEN : span);
  return spans.split(/(\s+)/).map(word => {
    const core = bare(word);
    return refersToSomething(core) ? word.replace(core, () => HIDDEN) : word;
  }).join("").replace(/\[hidden\](?:[^\S\n]+\[hidden\])+/g, HIDDEN);
}
/** A word without the punctuation around it. A leading dot, slash, # or @ stays: it carries meaning. */
function bare(word: string): string {
  return word.replace(/^[\p{Ps}\p{Pi}"'`*_,;:!?]{1,50}/u, "").replace(/[\p{Pe}\p{Pf}"'`*_,;:!?.\u2026]{1,50}$/u, "");
}

function shorten(text: string, limit: number, cut: boolean): string {
  const characters = Array.from(text);
  if (characters.length < limit || (characters.length === limit && !cut)) return cut ? `${text}\u2026` : text;
  const kept = characters.slice(0, limit - 1).join("");
  const boundary = kept.search(/\s\S*$/);
  return `${(boundary > kept.length / 2 ? kept.slice(0, boundary) : kept).trimEnd()}\u2026`;
}

/** Control, direction and zero-width characters could hide or split a reference. */
const normalized = (text: string): string => text.normalize("NFKC").replace(/\r\n?/g, "\n")
  .replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\u{e0000}-\u{e007f}]/gu, "");

/** Already redacted text in, at most `limit` readable characters out, or null when nothing is left to show. */
export function previewText(redacted: string, limit: number): string | null {
  if (!redacted.trim() || limit < 2 || INJECTED.test(redacted.trimStart())) return null;
  // Not trimmed yet: the first line's indentation says that it is code.
  let text = redacted;
  let cut = false;
  if (text.length > CLEANED_CHARACTERS) {
    // Drop the last, possibly halved, word as well.
    text = text.slice(0, CLEANED_CHARACTERS).replace(/\S{1,200}$/, "");
    cut = true;
  }
  const tag = text.search(TAG);
  if (tag >= 0) { text = text.slice(0, tag); cut = true; }
  // Only a fence of the same character and at least the same length, alone on its line and not indented as code,
  // ends a block. Otherwise the rest is code.
  text = text.replace(/(?:(`{3,})[\s\S]*?(?:\n {0,3}\1`*[ \t]*(?=\n|$)|$)|(~{3,})[\s\S]*?(?:\n {0,3}\2~*[ \t]*(?=\n|$)|$))/g, " [code] ")
    .split("\n").filter(line => !/^(?: {4}| {0,3}\t|\s*[$%>] )/.test(line)).join("\n");
  text = hideReferences(text).replace(/[^\S\n]+/g, " ").replace(/ ?\n ?/g, "\n").replace(/\n{3,}/g, "\n\n").trim();
  if (!/\p{L}/u.test(text.replace(/\[(?:hidden|code|credential|content hidden|path)\]/g, ""))) return null;
  return shorten(text, limit, cut);
}

/**
 * "user" when this event is clearly the sharer's own text, else null. The role
 * does not settle it: wrappers, command output, compaction summaries and other
 * agents' messages carry the user's too. Only the reader sees the stored line,
 * so nothing counts until it states that the content is text. The harness
 * prompt log ("history") names no author and never counts.
 */
function speaker(event: RawEvent): SharePreviewMessage["role"] | null {
  if (event.toolName || event.toolStatus || event.toolUseId) return null;
  if (event.kind !== "session_event" || event.contentKind !== "text") return null;
  const author = typeof event.actorName === "string" ? event.actorName : event.actorName == null ? "" : null;
  if (author === null) return null;
  if (event.actorRole === "user" && (author === "" || author === "human" || /^ctl:\S+$/.test(author))) return "user";
  // The page and the tool promise only the sharer's own messages, so the
  // assistant's never count, whatever the reader states about them.
  return null;
}

/** The first readable messages of a session's first page, redacted like the full read and then reduced further. */
export function previewMessages(events: readonly unknown[], identity: { sessionId: string; source: string }): SharePreviewMessage[] {
  const foreign = foreignSessionIds(events, identity.sessionId);
  const messages: SharePreviewMessage[] = [];
  let remaining = PREVIEW_MAX_CHARACTERS;
  for (const value of events) {
    if (messages.length === PREVIEW_MAX_MESSAGES) break;
    if (!value || typeof value !== "object" || Array.isArray(value)) return [];
    const raw = value as RawEvent;
    const role = speaker(raw);
    if (!role || typeof raw.content !== "string") continue;
    const projected = projectShareEvent({ ...raw, content: normalized(raw.content) }, identity, foreign);
    if (!projected) return [];
    const text = typeof projected.content === "string"
      ? previewText(projected.content, Math.min(MESSAGE_MAX_CHARACTERS, remaining)) : null;
    // A transcript can hold the same message twice.
    if (text === null || messages.some(message => message.role === role && message.text === text)) continue;
    messages.push({ role, text });
    remaining -= Array.from(text).length;
  }
  return messages;
}
