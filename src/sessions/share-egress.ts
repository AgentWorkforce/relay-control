import { createHash } from "node:crypto";
import { SHARE_ANALYSIS_ALLOWLIST } from "./share-analysis-allowlist.js";
import { redactLegacyShareText } from "./share-egress-legacy.js";

type RecordValue = Record<string, unknown>;
const record = (value: unknown): value is RecordValue => !!value && typeof value === "object" && !Array.isArray(value);

/** Issued credential classes. Keep this list aligned with prefix issuers in src/. */
export const SHARE_REDACT_TOKEN_PREFIXES = [
  "sh_at_", "sh_hb_", "sh_rt_", "sh_ir_", "sh_wk_", "sh_sr_", "sh_ek_", "sh_wrk_enr_", "sh_wrk_",
  "sh_inv_", "sh_pr_", "sh_clicred_", "sh_dc_", "sh_fr_", "sh_lt_", "sh_ht_",
  "sh_dfi_", "sh_dfp_", "sh_el_", "sh_pv_", "sh_ps_", "sh_sk_", "sh_cb_",
  "rth_at_", "rth_rt_", "cld_at_", "mcp_at_", "mcp_rt_", "rc_seat_", "rc_claim_", "rc_own_",
  "at_live_", "nt_live_", "fk_live_", "wh_live_",
] as const;

type MatcherNode = { next: Map<string, number>; fail: number; longest: number };

/** Build the foreign-ID matcher once, then scan each JSON leaf with it. */
function identifierRedactor(identifiers: ReadonlySet<string>, marker = "[other session]"): (value: string) => string {
  if (!identifiers.size) return value => value;
  const nodes: MatcherNode[] = [{ next: new Map(), fail: 0, longest: 0 }];
  for (const id of identifiers) {
    if (!id) continue;
    let state = 0;
    for (let index = 0; index < id.length; index++) {
      const char = id[index]!;
      let next = nodes[state]!.next.get(char);
      if (next === undefined) {
        next = nodes.length;
        nodes[state]!.next.set(char, next);
        nodes.push({ next: new Map(), fail: 0, longest: 0 });
      }
      state = next;
    }
    nodes[state]!.longest = Math.max(nodes[state]!.longest, id.length);
  }
  const queue: number[] = [];
  for (const next of nodes[0]!.next.values()) queue.push(next);
  for (let head = 0; head < queue.length; head++) {
    const state = queue[head]!;
    for (const [char, next] of nodes[state]!.next) {
      let fallback = nodes[state]!.fail;
      while (fallback && !nodes[fallback]!.next.has(char)) fallback = nodes[fallback]!.fail;
      nodes[next]!.fail = nodes[fallback]!.next.get(char) ?? 0;
      nodes[next]!.longest = Math.max(nodes[next]!.longest, nodes[nodes[next]!.fail]!.longest);
      queue.push(next);
    }
  }
  return value => {
    const spans: Array<[number, number]> = [];
    let state = 0;
    for (let index = 0; index < value.length; index++) {
      const char = value[index]!;
      while (state && !nodes[state]!.next.has(char)) state = nodes[state]!.fail;
      state = nodes[state]!.next.get(char) ?? 0;
      const length = nodes[state]!.longest;
      if (!length) continue;
      let start = index - length + 1;
      while (spans.length && start <= spans.at(-1)![1]) {
        start = Math.min(start, spans.pop()![0]);
      }
      spans.push([start, index + 1]);
    }
    if (!spans.length) return value;
    const output: string[] = [];
    let from = 0;
    for (const [start, end] of spans) {
      output.push(value.slice(from, start), marker);
      from = end;
    }
    output.push(value.slice(from));
    return output.join("");
  };
}

const CREDENTIAL_BOUNDARY = String.raw`(?:(?<![A-Za-z0-9])|(?<=\\[nrt])|(?<=\\x1b\[[0-9;]{1,16}m)|(?<=\\u001b\[[0-9;]{1,16}m)|(?<=ESC\[[0-9;]{0,16}[mK])|(?<=%0[Aa])|(?<=%3[Dd])|(?<=\x1b\[[0-9;]{0,16}[mK]))`;
const PREFIXED = new RegExp(`${CREDENTIAL_BOUNDARY}(?:(?:${[...SHARE_REDACT_TOKEN_PREFIXES,
  "gh[pousr]_", "github_pat_", "rk_live_", "sk_live_", "sk_test_", "rk_test_",
  "npm_", "hf_", "whsec_", "rcc1_"].join("|")})[A-Za-z0-9_-]{16,}|(?:sk-|xox[a-z]-|glpat-)[A-Za-z0-9_-]{16,}|(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])|AIza[A-Za-z0-9_-]{20,})`, "g");
const B64 = /^[A-Za-z0-9_-]{8,}$/;
const URLS = new RegExp(String.raw`${CREDENTIAL_BOUNDARY}[A-Za-z][A-Za-z0-9+.-]{0,20}://[^\s"'<>\\,]+`, "gi");
const QUERY_SECRET_VALUE = /[?&](token|key|password|secret|auth|api[_-]?key|access[_-]?token|refresh[_-]?token|X-Amz-Signature|X-Amz-Security-Token)=([^&#]*)/gi;
const SHARE_LINK = /((?:\/|\\{1,2}\/|%2f|%252f)?cloud(?:\/|\\{1,2}\/|%2f|%252f)shared(?:\/|\\{1,2}\/|%2f|%252f))([A-Za-z0-9_-]{16,})/gi;
const CONNECT_LINK = /((?:\/|\\{1,2}\/|%2f|%252f)?(?:cloud(?:\/|\\{1,2}\/|%2f|%252f))?connect(?:\/|\\{1,2}\/|%2f|%252f))([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/gi;
const ANSI_JWT = /(\x1b\[[0-9;]{1,16}m)eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g;
const QUOTED_CREDENTIAL_START = /(?<![A-Za-z0-9_-])([A-Za-z0-9_-]{1,64})(?:\\{0,4}["'])?[ \t]{0,16}[:=][ \t]{0,16}(\\{0,4})(["'])/gi;
const BASIC_AUTH = new RegExp(`${CREDENTIAL_BOUNDARY}authorization["']?[ \\t]{0,16}[:=][ \\t]{0,16}["']?Basic[ \\t]{1,16}[A-Za-z0-9+/=_-]+`, "gi");
const BEARER = new RegExp(`${CREDENTIAL_BOUNDARY}Bearer[ \\t]{1,16}[A-Za-z0-9._~+/-]{12,}`, "gi");
const KEY_VALUE = new RegExp(`${CREDENTIAL_BOUNDARY}([A-Za-z0-9_-]{0,48}(?:password|passwd|pwd|secret|token|key|authorization|_pass))(?:\\\\{0,4}["'])?[ \\t]{0,16}([:=])(?![=])[ \\t]{0,16}(\\\\{0,4}["']?)((?:\\\\(?!["'nrt])|[^\\s"',;}\\\\])+)`, "gi");
const SECRET_FLAG_NAME = /^(?:--(?:[a-z0-9_-]{0,32}(?:password|token|secret|api-key|secret-key|access-key|cookie)|user)|-u)$/i;
const SECRET_FLAG = /(--[a-z0-9_-]{0,32}(?:password|token|secret|api-key|secret-key|access-key|cookie)|--user|(?<![A-Za-z0-9_-])-u)(?==|[ \t])/gi;
const SECRET_FIELD = /(?:password|passwd|pwd|secret|token|key|authorization|_pass)$/i;
const HEADER_FIELD = /^(?:cookie|set-cookie|authorization|proxy-authorization):?$/i;
const EXTRA_SECRET_FIELD = /^(?:(?:[A-Za-z0-9_-]*[_-])?connect_id|x-amz-signature|x-amz-security-token|pass|passphrase|credentials?|private[_-]?key)$/i;
const PAIR_NAME_FIELD = /^(?:name|key|header|headerName|field)$/i;
const PAIR_VALUE_FIELD = /^(?:value|val|headerValue)$/i;
const COMPOUND_ARRAY_CREDENTIAL_NAME = /^(?:(?:[A-Za-z0-9]+[_-])+(?:password|passwd|pwd|secret|token|key|authorization|pass)|(?:api|access|refresh|client)(?:Key|Token|Secret))$/i;
const BARE_ARRAY_CREDENTIAL_NAME = /^(?:password|passwd|pwd|secret|token|key|authorization|pass)$/i;
const SHARE_JSON_MAX_DEPTH = 8;
const SHARE_JSON_MAX_NODES = 50_000;
const CONTENT_HIDDEN = "[content hidden]";

function secretField(key: string, value: unknown): boolean {
  if (value === null || value === "") return false;
  if (/^room$/i.test(key) && typeof value === "string" &&
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)) return true;
  if (EXTRA_SECRET_FIELD.test(key)) return typeof value === "string" || Array.isArray(value);
  if (HEADER_FIELD.test(key)) return true;
  if (!SECRET_FIELD.test(key.slice(-64))) return false;
  // The earlier egress barrier hid even short key values. Keep that floor.
  if (record(value) && value.type === "string" && Object.keys(value).every(field =>
    ["type", "description", "required"].includes(field))) return false;
  if (typeof value === "string") {
    if (/^(?:string|boolean|z\.string\(\)|process\.env\.[\w]+|os\.environ[\w.]+)$/.test(value)) return false;
  }
  return true;
}

function secretFlag(flag: string): boolean {
  return SECRET_FLAG_NAME.test(flag) && !/^--max-tokens?$/i.test(flag);
}

function jsonInput(value: string): unknown {
  if (!/^[ \t\r\n]*[\[{\"]/.test(value)) return undefined;
  try {
    const parsed: unknown = JSON.parse(value);
    return typeof parsed === "string" || Array.isArray(parsed) || record(parsed) ? parsed : undefined;
  } catch { return undefined; }
}

/** JSON.parse keeps only the last duplicate field, so inspect keys first. */
function hasDuplicateJsonKeys(value: string): boolean {
  const scopes: Array<Set<string> | null> = [];
  for (let index = 0; index < value.length; index++) {
    const char = value[index]!;
    if (char === "{") { scopes.push(new Set()); continue; }
    if (char === "[") { scopes.push(null); continue; }
    if (char === "}" || char === "]") { scopes.pop(); continue; }
    if (char !== '"') continue;
    const start = index++;
    while (index < value.length) {
      if (value[index] === "\\") { index += 2; continue; }
      if (value[index] === '"') break;
      index++;
    }
    const keys = scopes.at(-1);
    if (!keys || index >= value.length) continue;
    let after = index + 1;
    while (/[ \t\r\n]/.test(value[after] ?? "")) after++;
    if (value[after] !== ":") continue;
    let key: string;
    try { key = JSON.parse(value.slice(start, index + 1)) as string; }
    catch { continue; }
    if (keys.has(key)) return true;
    keys.add(key);
  }
  return false;
}

type JsonProjection = { value: unknown; changed: boolean };
type JsonBudget = { nodes: number; keyOpen?: "header" | "body" };
const KEY_OPEN = /-----BEGIN (?:RSA |DSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----(?![\s\S]*-----END )/;

/** A PEM split across JSON strings still belongs to the same secret. */
function splitKeyLeaf(value: string, budget: JsonBudget): boolean {
  if (budget.keyOpen) {
    if (/-----END [A-Z ]{0,32}PRIVATE KEY-----/.test(value)) { budget.keyOpen = undefined; return true; }
    if (/^[\sA-Za-z0-9+/=]+$/.test(value) &&
        (budget.keyOpen === "body" || /[A-Za-z0-9+/=]{16,}/.test(value))) {
      budget.keyOpen = "body";
      return true;
    }
  }
  if (value.includes("-----BEGIN ") && KEY_OPEN.test(value)) budget.keyOpen = "header";
  return false;
}

/** A bounded leaf can still contain structured text that needs a full walk. */
function possiblyStructuredLeaf(value: string): boolean {
  return value.includes('"') && (value.includes("{") || value.includes("["));
}

function redactJsonValue(value: unknown, depth: number, budget: JsonBudget, redactIds: (value: string) => string): JsonProjection {
  budget.nodes++;
  if (typeof value === "string" && splitKeyLeaf(value, budget)) return { value: "[credential]", changed: true };
  if (typeof value === "number" && redactIds(String(value)) !== String(value)) return { value: "[other session]", changed: true };
  if (depth > SHARE_JSON_MAX_DEPTH || budget.nodes > SHARE_JSON_MAX_NODES) {
    if (typeof value === "string" && !possiblyStructuredLeaf(value)) {
      const redacted = redactPlainText(value, redactIds);
      return { value: redacted, changed: redacted !== value };
    }
    return { value: CONTENT_HIDDEN, changed: true };
  }
  if (typeof value === "string") {
    if (depth === SHARE_JSON_MAX_DEPTH) {
      if (possiblyStructuredLeaf(value)) return { value: CONTENT_HIDDEN, changed: true };
      const redacted = redactPlainText(value, redactIds);
      return { value: redacted, changed: redacted !== value };
    }
    const nested = jsonInput(value);
    if (nested !== undefined) {
      if (hasDuplicateJsonKeys(value)) return { value: CONTENT_HIDDEN, changed: true };
      const projected = redactJsonValue(nested, depth + 1, budget, redactIds);
      return projected.changed ? { value: JSON.stringify(projected.value), changed: true } : { value, changed: false };
    }
    const redacted = (value.includes("{") || value.includes("["))
      ? redactEmbeddedJson(value, redactIds, budget, depth + 1)
      : redactPlainText(value, redactIds);
    return { value: redacted, changed: redacted !== value };
  }
  if (Array.isArray(value)) {
    let changed = false;
    const result = value.map((item, index) => {
      const dockerUser = value[0] === "docker" &&
        (value[1] === "run" || value[1] === "exec" || value[1] === "compose" && value[2] === "run") &&
        typeof item === "string" && /^\d{1,5}:\d{1,5}$/.test(item);
      if (index > 0 && typeof value[index - 1] === "string" &&
          !dockerUser && (secretFlag(value[index - 1]) ||
            (HEADER_FIELD.test(value[index - 1]) || EXTRA_SECRET_FIELD.test(value[index - 1]) ||
              COMPOUND_ARRAY_CREDENTIAL_NAME.test(value[index - 1]) ||
              value.length === 2 && BARE_ARRAY_CREDENTIAL_NAME.test(value[index - 1])) &&
            secretField(value[index - 1], item))) {
        changed = true;
        return "[credential]";
      }
      const projected = redactJsonValue(item, depth + 1, budget, redactIds);
      changed ||= projected.changed;
      return projected.value;
    });
    return { value: changed ? result : value, changed };
  }
  if (record(value)) {
    let changed = false;
    const result: RecordValue = Object.create(null) as RecordValue;
    const usedKeys = new Set<string>();
    const nextSuffix = new Map<string, number>();
    const entries = Object.entries(value);
    const namedFields = entries.some(([key]) => PAIR_VALUE_FIELD.test(key))
      ? entries.filter(([key, item]) => PAIR_NAME_FIELD.test(key) && typeof item === "string")
        .map(([, item]) => item as string)
      : [];
    for (const [key, item] of entries) {
      const projectedKey = redactPlainText(key, redactIds);
      let outputKey = projectedKey;
      if (usedKeys.has(outputKey)) {
        let suffix = nextSuffix.get(projectedKey) ?? 2;
        while (usedKeys.has(`${projectedKey} (${suffix})`)) suffix++;
        outputKey = `${projectedKey} (${suffix})`;
        nextSuffix.set(projectedKey, suffix + 1);
      }
      usedKeys.add(outputKey);
      changed ||= outputKey !== key;
      const pairName = PAIR_NAME_FIELD.test(key) && key.toLowerCase() !== "key" &&
        typeof item === "string" && namedFields.includes(item);
      const pairedValue = PAIR_VALUE_FIELD.test(key) && namedFields.some(name => secretField(name, item));
      if (pairedValue || (!pairName && secretField(key, item))) {
        result[outputKey] = "[credential]";
        changed = true;
        continue;
      }
      const projected = redactJsonValue(item, depth + 1, budget, redactIds);
      result[outputKey] = projected.value;
      changed ||= projected.changed;
    }
    return { value: changed ? result : value, changed };
  }
  return { value, changed: false };
}

/** Consume each cookie header once, stopping at its closing quote or line break. */
function redactCookieHeaders(value: string): string {
  const headers = /(?:\b|(?<=\\[nrt]))((?:Set-)?Cookie:)/gi;
  const output: string[] = [];
  let from = 0;
  for (let match = headers.exec(value); match; match = headers.exec(value)) {
    const start = headers.lastIndex;
    const quote = match.index > 0 && (value[match.index - 1] === '"' || value[match.index - 1] === "'")
      ? value[match.index - 1] : null;
    let end = start;
    while (end < value.length) {
      if (value[end] === "\n" || value[end] === "\r" ||
          (quote && value[end] === quote && value[end - 1] !== "\\" &&
            /^[\s,)\]}]?$/.test(value[end + 1] ?? ""))) break;
      end++;
    }
    if (end === start) continue;
    output.push(value.slice(from, match.index), `${match[1]} [credential]`);
    from = end;
    headers.lastIndex = end;
  }
  if (!output.length) return value;
  output.push(value.slice(from));
  return output.join("");
}

/** Single-quoted dictionaries are not JSON, but their header values are private. */
function redactSingleQuotedFields(value: string): string {
  const fields = /'(?:Cookie|Set-Cookie|Authorization|Proxy-Authorization)'[ \t]{0,16}:[ \t]{0,16}'/gi;
  const output: string[] = [];
  let from = 0;
  for (let match = fields.exec(value); match; match = fields.exec(value)) {
    let end = fields.lastIndex;
    while (end < value.length) {
      if (value[end] === "'" && value[end - 1] !== "\\") break;
      end++;
    }
    output.push(value.slice(from, fields.lastIndex), "[credential]");
    from = end;
    fields.lastIndex = end;
  }
  if (!output.length) return value;
  output.push(value.slice(from));
  return output.join("");
}

/** A quoted credential can contain JSON, commas, spaces or brackets. */
function redactQuotedCredentials(value: string): string {
  const output: string[] = [];
  let from = 0;
  QUOTED_CREDENTIAL_START.lastIndex = 0;
  for (let match = QUOTED_CREDENTIAL_START.exec(value); match; match = QUOTED_CREDENTIAL_START.exec(value)) {
    const start = QUOTED_CREDENTIAL_START.lastIndex;
    let end = start;
    while (end < value.length) {
      if (value[end] === match[3]) {
        let slashes = 0;
        while (end - slashes - 1 >= start && value[end - slashes - 1] === "\\") slashes++;
        if (slashes === match[2]!.length) { end -= slashes; break; }
      }
      end++;
    }
    if (!secretField(match[1]!, value.slice(start, end))) continue;
    output.push(value.slice(from, start), "[credential]");
    from = end;
    QUOTED_CREDENTIAL_START.lastIndex = end;
  }
  if (!output.length) return value;
  output.push(value.slice(from));
  return output.join("");
}

/** Keep a quoted flag value intact until it can be replaced as one span. */
function redactQuotedFlagValues(value: string): string {
  SECRET_FLAG.lastIndex = 0;
  const output: string[] = [];
  let from = 0;
  for (let match = SECRET_FLAG.exec(value); match; match = SECRET_FLAG.exec(value)) {
    const flag = match[1]!;
    if (!secretFlag(flag)) continue;
    let start = SECRET_FLAG.lastIndex;
    if (value[start] === "=") start++;
    else while (value[start] === " " || value[start] === "\t") start++;
    let escapeLength = 0;
    while (escapeLength < 4 && value[start + escapeLength] === "\\") escapeLength++;
    const quote = value[start + escapeLength];
    if (quote !== '"' && quote !== "'") continue;
    start += escapeLength + 1;
    let end = start;
    while (end < value.length) {
      if (value[end] === quote) {
        let slashes = 0;
        while (end - slashes - 1 >= start && value[end - slashes - 1] === "\\") slashes++;
        if (slashes === escapeLength) { end -= slashes; break; }
      }
      end++;
    }
    const raw = value.slice(start, end);
    const before = value.slice(Math.max(0, match.index - 80), match.index);
    if ((flag === "-u" || flag.toLowerCase() === "--user") && /^\d{1,5}:\d{1,5}$/.test(raw) &&
        /(?:^|\s)docker\s+(?:run|exec)(?:\s+[^\r\n]{0,64})?$/.test(before) && !/\bcurl\b/.test(before)) continue;
    output.push(value.slice(from, start), "[credential]");
    from = end;
    SECRET_FLAG.lastIndex = end;
  }
  if (!output.length) return value;
  output.push(value.slice(from));
  return output.join("");
}

/** Hide headers before their bracketed values can be mistaken for JSON ranges. */
function maskPlainHeaders(value: string): string {
  const output: string[] = [];
  let from = 0;
  let depth = 0;
  let quoted = false;
  let escaped = false;
  for (let index = 0; index < value.length; index++) {
    const char = value[index]!;
    if (depth === 0 && (char === "C" || char === "c" || char === "S" || char === "s" ||
        char === "A" || char === "a" || char === "P" || char === "p") &&
        (index === 0 || !/[A-Za-z0-9_-]/.test(value[index - 1]!))) {
      const header = /^(?:Set-)?Cookie:|^(?:Proxy-)?Authorization:/i.exec(value.slice(index, index + 32))?.[0];
      if (header) {
        const quote = value[index - 1] === '"' || value[index - 1] === "'" ? value[index - 1] : null;
        let end = index + header.length;
        while (end < value.length) {
          if (value[end] === "\n" || value[end] === "\r") break;
          if (quote && value[end] === quote && value[end - 1] !== "\\" &&
              /^[\s,)\]}]?$/.test(value[end + 1] ?? "")) break;
          end++;
        }
        output.push(value.slice(from, index), `${header} [credential]`);
        from = end;
        index = end - 1;
        continue;
      }
    }
    if (quoted) {
      if (escaped) escaped = false;
      else if (char === "\\") escaped = true;
      else if (char === '"') quoted = false;
    } else if (char === '"') quoted = true;
    else if (char === "{" || char === "[") depth++;
    else if ((char === "}" || char === "]") && depth > 0) depth--;
  }
  if (!output.length) return value;
  output.push(value.slice(from));
  return output.join("");
}

/** Redact command values without a fixed length cap or a search from every flag candidate. */
function redactCommandSecrets(value: string): string {
  SECRET_FLAG.lastIndex = 0;
  const output: string[] = [];
  let from = 0;
  for (let match = SECRET_FLAG.exec(value); match; match = SECRET_FLAG.exec(value)) {
    const flag = match[1]!;
    let end = SECRET_FLAG.lastIndex;
    if (value[end] === "=") end++;
    else while (value[end] === " " || value[end] === "\t") end++;
    if (end >= value.length || !secretFlag(flag)) continue;
    const start = end;
    const quote = value[end] === '"' || value[end] === "'" ? value[end++] : null;
    if (quote) {
      while (end < value.length) {
        if (value[end] === quote && value[end - 1] !== "\\") { end++; break; }
        end++;
      }
    } else {
      while (end < value.length && !/[\s"',;]/.test(value[end]!)) end++;
    }
    if (end === start) continue;
    const raw = value.slice(start, end);
    if (flag.toLowerCase() === "-u") {
      if (!raw.includes(":")) continue;
      const before = value.slice(Math.max(0, match.index - 80), match.index);
      if (/^\d{1,5}:\d{1,5}$/.test(raw) &&
          /(?:^|\s)docker\s+(?:run|exec)(?:\s+[^\r\n]{0,64})?$/.test(before) && !/\bcurl\b/.test(before)) continue;
    }
    output.push(value.slice(from, match.index), match[0].slice(0, -flag.length), "[credential]");
    from = end;
    SECRET_FLAG.lastIndex = end;
  }
  if (!output.length) return value;
  output.push(value.slice(from));
  return output.join("");
}

/** Hide an eyJ header.payload.signature wherever it sits inside a token run. */
function hideJwts(run: string, offset: number, text: string): string {
  if (!run.includes("eyJ")) return run;
  const parts = run.split(".");
  const out: string[] = [];
  for (let i = 0; i < parts.length; i++) {
    let at = parts[i]!.search(/(?<![A-Za-z0-9])eyJ/);
    if (i === 0 && at < 0 && /^[nrt]eyJ/.test(parts[i]!) && text[offset - 1] === "\\") at = 1;
    if (i === 0 && at < 0 && /^(?:0[Aa]|3[Dd])eyJ/.test(parts[i]!) && text[offset - 1] === "%") at = 2;
    if (i === 0 && at < 0) {
      const colour = /^([0-9;]{0,16}[mK])eyJ/.exec(parts[i]!);
      if (colour && /(?:\x1b|\\x1b|\\u001b|ESC)\[$/.test(text.slice(Math.max(0, offset - 20), offset))) {
        at = colour[1]!.length;
      }
    }
    if (at >= 0 && parts[i]!.length - at >= 8 && B64.test(parts[i + 1] ?? "") && B64.test(parts[i + 2] ?? "")) {
      out.push(parts[i]!.slice(0, at) + "[credential]");
      i += 2;
    } else out.push(parts[i]!);
  }
  return out.join(".");
}

function credentialQuery(url: string): boolean {
  QUERY_SECRET_VALUE.lastIndex = 0;
  for (let match = QUERY_SECRET_VALUE.exec(url); match; match = QUERY_SECRET_VALUE.exec(url)) {
    if (!match[2]) continue;
    if (match[1]!.toLowerCase() !== "key" || !/^[a-z]{1,8}$/i.test(match[2]!)) return true;
  }
  return false;
}

/** Explicit identifiers discovered in foreign-session metadata or evidence. */
export function foreignSessionIds(value: unknown, ownSessionId: string): Set<string> {
  const found = new Set<string>();
  const visit = (item: unknown): void => {
    if (Array.isArray(item)) { for (const entry of item) visit(entry); return; }
    if (!record(item)) return;
    for (const [key, entry] of Object.entries(item)) {
      if (/^(?:sessionId|parentSessionId|childSessionId|relatedSessionId)$/i.test(key) && typeof entry === "string" && entry !== ownSessionId) {
        found.add(entry);
      } else if (/^(?:childSessionIds|relatedSessionIds)$/i.test(key) && Array.isArray(entry)) {
        for (const id of entry) if (typeof id === "string" && id !== ownSessionId) found.add(id);
      }
      visit(entry);
    }
  };
  visit(value);
  return found;
}

/** Plain transcript text and cut-off JSON still need a bounded credential scan. */
function redactPlainText(value: string, redactIds: (value: string) => string): string {
  let text = redactQuotedFlagValues(maskPlainHeaders(redactCutoffPairs(redactIds(value))));
  text = text.replace(/\b([A-Za-z_$][A-Za-z0-9_$]*\[(?:\d+|["'][A-Za-z_-]+["'])\])([ \t]*[:=][ \t]*)(["']?[^\s,;"']+["']?)/g,
    (match, label: string, separator: string) => {
      const container = label.slice(0, label.indexOf("["));
      const field = /\[["']([A-Za-z_-]+)["']\]/.exec(label)?.[1];
      return (
      /(?:tokens?|secrets?|passwords?)$/i.test(container) || field && secretField(field, "synthetic-secret")
        ? `${label}${separator}[credential]` : match);
    });
  // A lone quoted header is documentation, not key material. Check a bounded
  // preview before looking for a footer, so repeated headers remain linear.
  const keyHeader = /-----BEGIN (?:RSA |DSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/g;
  const parts: string[] = [];
  let from = 0;
  for (let match = keyHeader.exec(text); match; match = keyHeader.exec(text)) {
    const footer = match[0].replace("BEGIN", "END");
    const preview = text.slice(keyHeader.lastIndex, keyHeader.lastIndex + 512);
    const hasMaterial = /[A-Za-z0-9+/=]{40,}/.test(preview);
    if (!hasMaterial && !preview.includes(footer)) continue;
    parts.push(text.slice(from, match.index), "[credential]");
    const end = text.indexOf(footer, keyHeader.lastIndex);
    if (end < 0) { from = text.length; break; }
    from = end + footer.length;
    keyHeader.lastIndex = from;
  }
  if (parts.length) text = parts.concat(text.slice(from)).join("");

  // Each URL is consumed once. No pattern searches to the end of a long URL
  // and then backtracks to each earlier http:// candidate.
  text = text.replace(URLS, url => {
    const authorityStart = url.indexOf("://") + 3;
    let authorityEnd = authorityStart;
    while (authorityEnd < url.length && !"/?#".includes(url[authorityEnd]!)) authorityEnd++;
    const authority = url.slice(authorityStart, authorityEnd);
    const at = authority.lastIndexOf("@");
    const ordinaryGitRemote = /^(?:ssh|git):/i.test(url) && authority.slice(0, at) === "git";
    const nestedCredentialUrl = /[A-Za-z][A-Za-z0-9+.-]{0,20}:\/\/[^/\s?#]{0,1024}@/.test(url.slice(authorityEnd));
    if ((at >= 0 && !ordinaryGitRemote) || nestedCredentialUrl || credentialQuery(url)) {
      return "[credential-bearing remote]";
    }
    return url;
  });
  text = redactQuotedCredentials(redactCommandSecrets(redactSingleQuotedFields(text)));
  text = text.replace(/("(?:Cookie|Set-Cookie|Authorization|Proxy-Authorization)"[ \t]{0,16}:)[^\r\n]*/gi,
    (_, key: string) => `${key}[credential]`);
  return redactCookieHeaders(text
    .replace(SHARE_LINK, (_, path: string) => `${path}[redacted]`)
    .replace(CONNECT_LINK, (_, path: string) => `${path}[redacted]`)
    .replace(PREFIXED, "[credential]")
    .replace(ANSI_JWT, (_, lead: string) => `${lead}[credential]`)
    .replace(/[A-Za-z0-9_.-]+/g, hideJwts)
    .replace(BASIC_AUTH, "[credential]")
    .replace(BEARER, "Bearer [credential]")
    .replace(/(?:(?<![A-Za-z0-9])|(?<=\\[nrt]))((?:x-)?api-key)[ \t]{0,16}:[ \t]{0,16}["']?[^\s"',;}]+/gi,
      (_, key: string) => `${key}: [credential]`)
    .replace(/\bauthorization[ \t]{0,16}:[ \t]{0,16}token[ \t]{1,16}[^\s"',;}]+/gi, "Authorization: token [credential]")
    .replace(/(?:(?<![A-Za-z0-9])|(?<=\\[nrt]))(?:X-Amz-Signature|X-Amz-Security-Token)=[^\s"',;}]+/gi, "[credential]")
    .replace(KEY_VALUE,
      (match, key: string, separator: string, quote: string, secret: string) => {
        if (secret === "[credential]") return match;
        if ((!quote && /^[{[]/.test(secret)) ||
            (!quote && /^(?:token|secret)$/i.test(key) && /^[A-Za-z_$][A-Za-z0-9_$.]*\(/.test(secret)) ||
            /^(?:process\.env\.|os\.environ\b)/.test(secret) || /^(?:string|boolean|z\.string\(\))$/.test(secret)) return match;
        if (/^key$/i.test(key) && !quote && /^[a-z]{1,8}$/i.test(secret)) return match;
        if (!quote && /^(?:primary|foreign|public|sort|partition|composite|unique)_key$|^max_tokens?$/i.test(key) && secret.length < 16) return match;
        if (!quote && !/(?:password|passwd|pwd)$/i.test(key) &&
            /^[a-z]+(?:[A-Z][a-z0-9]*)*$/.test(key) && /^[A-Za-z_$]+(?:\??\.[A-Za-z_$]+)+$/.test(secret) &&
            /[A-Z_$]/.test(secret)) return match;
        if (/^(?:token|secret)$/i.test(key) && !quote && !match.startsWith(`${key}=`) &&
            ((secret.length < 12 && /^[A-Za-z_$]+$/.test(secret)) ||
              (secret.length < 24 && /^[A-Za-z_$.]+$/.test(secret) && /[A-Z_$.]/.test(secret)))) return match;
        if (/^password$/i.test(key) && separator === ":" && !quote && /^(?:string|click)$/i.test(secret)) return match;
        return "[credential]";
      })
    .replace(/(?:[A-Za-z]:\\{1,2}Users\\{1,2}[^\\\s"'<>]+|\/Users\/[^/\s"'<>]+|\/home\/[^/\s"'<>]+|-Users-[^-\/\\\s"'<>]+)/g, "~")
    .replace(/(?:(?<![A-Za-z0-9])|(?<=\\[nrt]))connect_id["']?[ \t]{0,16}[:=][ \t]{0,16}["']?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, "connect_id=[redacted]")
    .replace(/\broom[ \t]{1,16}[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, "room [redacted]"));
}

/** Catch name/value pairs in truncated JSON and escaped tool output. */
function redactCutoffPairs(value: string): string {
  const names: Array<{ start: number; end: number; name: string }> = [];
  const nameField = /\\{0,4}"(?:name|key|header|headerName|field)\\{0,4}"[ \t]{0,16}:[ \t]{0,16}\\{0,4}"([^"\\\r\n]{1,64})/gi;
  for (let match = nameField.exec(value); match; match = nameField.exec(value)) {
    names.push({ start: match.index, end: nameField.lastIndex, name: match[1]! });
  }
  if (!names.length) return value;
  const valueField = /\\{0,4}"(?:value|val|headerValue)\\{0,4}"[ \t]{0,16}:[ \t]{0,16}(\\{0,4})"/gi;
  const output: string[] = [];
  let from = 0;
  let nearby = 0;
  for (let match = valueField.exec(value); match; match = valueField.exec(value)) {
    const start = valueField.lastIndex;
    while (nearby < names.length && names[nearby]!.end < match.index - 200) nearby++;
    const escapeLength = match[1]!.length;
    let end = start;
    while (end < value.length) {
      if (value[end] === "\n" || value[end] === "\r") break;
      if (value[end] === '"') {
        let slashes = 0;
        while (end - slashes - 1 >= start && value[end - slashes - 1] === "\\") slashes++;
        if (slashes === escapeLength) { end -= slashes; break; }
      }
      end++;
    }
    if (end <= start) continue;
    const actualValue = value.slice(start, end);
    let related = false;
    for (let index = nearby; index < names.length && names[index]!.start <= match.index + 200; index++) {
      const name = names[index]!;
      const between = value.slice(Math.min(name.end, start), Math.max(name.start, match.index));
      const ordinarySchema = /^(?:primary|foreign|public|sort|partition|composite|unique)_key$|^max_tokens?$/i.test(name.name) &&
        actualValue.length < 16;
      if (!between.includes("}") && !ordinarySchema && secretField(name.name, actualValue)) { related = true; break; }
    }
    if (!related) continue;
    output.push(value.slice(from, start), "[credential]");
    from = end;
    valueField.lastIndex = end;
  }
  if (!output.length) return value;
  output.push(value.slice(from));
  return output.join("");
}

type EmbeddedRange = { start: number; end: number; children: EmbeddedRange[]; hidden?: boolean };

/** Project balanced JSON inside logs without re-scanning every later opener. */
function redactEmbeddedJson(value: string, redactIds: (value: string) => string,
  budget: JsonBudget, depth: number): string {
  value = maskPlainHeaders(redactQuotedCredentials(redactQuotedFlagValues(value)));
  const roots: EmbeddedRange[] = [];
  const stack: Array<{ start: number; opener: "{" | "["; children: EmbeddedRange[]; hidden?: boolean }> = [];
  let head = 0;
  let quoted = false;
  let escaped = false;
  let ranges = 0;
  for (let index = 0; index < value.length; index++) {
    const char = value[index]!;
    if (quoted) {
      if (escaped) escaped = false;
      else if (char === "\\") escaped = true;
      else if (char === '"') quoted = false;
      continue;
    }
    if (stack.length > head && char === '"') { quoted = true; continue; }
    if (char === "{" || char === "[") {
      if (char === "[" && value[index - 1] === "\x1b") continue;
      if (stack.length - head >= 64) {
        roots.push(...stack[head]!.children);
        head++;
        if (head >= 1024) { stack.splice(0, head); head = 0; }
      }
      stack.push({ start: index, opener: char, children: [] });
      continue;
    }
    if (char !== "}" && char !== "]") continue;
    const frame = stack.length > head ? stack.at(-1) : undefined;
    if (!frame || (frame.opener === "{" ? char !== "}" : char !== "]")) continue;
    stack.pop();
    const hidden = ++ranges > SHARE_JSON_MAX_NODES || frame.hidden;
    const range: EmbeddedRange = { start: frame.start, end: index + 1,
      children: hidden ? [] : frame.children, hidden };
    if (stack.length > head) {
      const parent = stack.at(-1)!;
      if (hidden) parent.hidden = true;
      else parent.children.push(range);
    }
    else roots.push(range);
  }
  for (let index = head; index < stack.length; index++) roots.push(...stack[index]!.children);
  if (!roots.length) return redactPlainText(value, redactIds);
  const selected: Array<{ start: number; end: number; output: string; parsed?: unknown }> = [];
  const visit = (range: EmbeddedRange, depth: number): void => {
    if (range.hidden) {
      const raw = value.slice(range.start, range.end);
      selected.push({ start: range.start, end: range.end,
        output: raw.includes('"') ? CONTENT_HIDDEN : /^[{}\[\],\s0-9:.+-]*$/.test(raw) ? raw : redactPlainText(raw, redactIds) });
      return;
    }
    const raw = value.slice(range.start, range.end);
    if (raw.startsWith("[") && range.start > 0 && /[A-Za-z0-9_$]/.test(value[range.start - 1]!)) return;
    if (!raw.includes('"') && !sensitiveJsonLead(value.slice(Math.max(0, range.start - 160), range.start))) return;
    const parsed = jsonInput(raw);
    if (parsed !== undefined && typeof parsed !== "string") {
      if (hasDuplicateJsonKeys(raw)) {
        selected.push({ start: range.start, end: range.end, output: CONTENT_HIDDEN });
        return;
      }
      const projected = redactJsonValue(parsed, depth, budget, redactIds);
      selected.push({ start: range.start, end: range.end,
        output: projected.changed ? JSON.stringify(projected.value) : raw, parsed });
      return;
    }
    if (depth < 3) for (const child of range.children) visit(child, depth + 1);
  };
  for (const root of roots) visit(root, 0);
  if (!selected.length) return redactPlainText(value, redactIds);
  selected.sort((left, right) => left.start - right.start);
  const output: string[] = [];
  let from = 0;
  for (const range of selected) {
    const gap = value.slice(from, range.start);
    const whitespaceOnly = /^[\s]*$/.test(gap);
    output.push(whitespaceOnly ? gap : redactPlainText(gap, redactIds),
      !whitespaceOnly && sensitiveJsonLead(gap, range.parsed) ? "[credential]" : range.output);
    from = range.end;
  }
  output.push(redactPlainText(value.slice(from), redactIds));
  return output.join("");
}

/** A credential label immediately before a structured value owns that value. */
function sensitiveJsonLead(gap: string, parsed?: unknown): boolean {
  const tail = gap.slice(-160);
  if (/(?:^|[\s"'])(?:Set-)?Cookie[ \t]{0,16}:[ \t]{0,16}$/i.test(tail)) return true;
  if (/(?:^|[\s"'])?(?:Proxy-)?Authorization[ \t]{0,16}:[ \t]{0,16}(?:(?:token|Bearer|Basic)[ \t]{1,16})?$/i.test(tail)) return true;
  if (/(?:^|\s)--[a-z0-9_-]{0,32}(?:password|token|secret|api-key|cookie)(?:=|[ \t]{1,16})$/i.test(tail)) return true;
  const key = /(?:^|[\s"'])([A-Za-z0-9_-]{1,64})(?:\\{0,4}["'])?[ \t]{0,16}[:=][ \t]{0,16}$/i.exec(tail)?.[1];
  if (!key || /^(?:(?:primary|foreign|public|sort|partition|composite|unique)_key|max_tokens?|keys?)$/i.test(key)) return false;
  if (record(parsed) && parsed.type === "string" && !secretField(key, parsed)) return false;
  return secretField(key, "synthetic-secret");
}

/** A second egress barrier: parse structured text before scrubbing leaf strings. */
function shareTextRedactor(foreignIds: ReadonlySet<string>): (value: string) => string {
  const redactIds = identifierRedactor(foreignIds);
  return value => {
    const parsed = jsonInput(value);
    if (parsed === undefined) return redactEmbeddedJson(value, redactIds, { nodes: 0 }, 0);
    if (hasDuplicateJsonKeys(value)) return CONTENT_HIDDEN;
    const projected = redactJsonValue(parsed, 0, { nodes: 0 }, redactIds);
    return projected.changed ? JSON.stringify(projected.value) : value;
  };
}

export function redactShareText(value: string, foreignIds: ReadonlySet<string> = new Set()): string {
  const output = shareTextRedactor(foreignIds)(value);
  const projected = applyLegacyFloor(value, output, redactLegacyShareText(value, foreignIds), identifierRedactor(foreignIds));
  return value.length >= 1_048_576 && projected.length > value.length * 2 ? CONTENT_HIDDEN : projected;
}

// Two cuts of the same text: whole words, and their parts between slashes.
const FLOOR_WORDS = [
  /(?:(?!--)[^\s\x00-\x1f"'`\\,;:=(){}[\]<>&?|]){4,}/g,
  /(?:(?!--)[^\s\x00-\x1f"'`\\,;:=(){}[\]<>&?|/]){4,}/g,
];

const JSON_ESCAPE = /\\(?:u([0-9a-fA-F]{4})|(["\\/bfnrt]))/g;
const JSON_ESCAPED: Record<string, string> = { b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };

/** The text as written, and as each level of JSON decoding shows it. */
function decodedForms(text: string): string[] {
  const forms = [text];
  while (forms.length <= SHARE_JSON_MAX_DEPTH + 1 && text.includes("\\")) {
    const next = text.replace(JSON_ESCAPE, (_, hex: string | undefined, char: string) =>
      hex ? String.fromCharCode(parseInt(hex, 16)) : JSON_ESCAPED[char] ?? char);
    if (next === text) break;
    forms.push(text = next);
  }
  return forms;
}

/** A word that main's rules hide everywhere in the original must not stay readable. */
function applyLegacyFloor(value: string, output: string, legacy: string, redactIds: (value: string) => string): string {
  if (legacy === value) return output;
  // The output decodes JSON escapes and cuts words at hidden identifiers, so compare those forms too.
  const originals = decodedForms(value).flatMap(form => { const cut = redactIds(form); return cut === form ? [form] : [form, cut]; });
  const readable = decodedForms(legacy);
  for (const words of FLOOR_WORDS) {
    const kept = new Set<string>();
    for (const form of readable) for (const word of form.match(words) ?? []) kept.add(word);
    const missed = new Set<string>();
    for (const form of originals) for (const word of form.match(words) ?? []) if (!kept.has(word)) missed.add(word);
    // A word glued to a marker is the rest of a word the new rules hid only in part.
    if (missed.size) output = output.replace(words, (word, offset: number) => missed.has(word) ||
      !kept.has(word) && output.startsWith("[credential]", offset - 12) ? "[credential]"
      : output[offset - 1] === "\\" && missed.has(word.slice(1)) ? `${word[0]}[credential]` : word);
  }
  return output;
}

export type ShareEvent = {
  eventId: string; ts: string; source: string; type?: string; kind?: string;
  role?: string; actorName?: string; actorRole?: string; content?: string | null; contentTruncated?: boolean;
  toolName?: string; toolStatus?: string; messageId?: string; toolUseId?: string;
};

const opaqueId = (value: string): string => createHash("sha256").update(value).digest("hex").slice(0, 32);

function privateIdentifiers(value: RecordValue): Set<string> {
  const identifiers = new Set<string>();
  for (const key of ["machineId", "userId", "projectId", "nativeResumeId", "resumeId", "parentSessionId", "childSessionId", "repositoryRemote"] as const) {
    if (typeof value[key] === "string" && value[key]) identifiers.add(value[key] as string);
  }
  return identifiers;
}

/** Only fields the shared transcript may render cross-org; everything else is discarded. */
export function projectShareEvent(value: unknown, identity: { sessionId: string; source: string }, foreignIds: ReadonlySet<string>): ShareEvent | null {
  if (!record(value) || typeof value.eventId !== "string" || typeof value.ts !== "string" || !Number.isFinite(Date.parse(value.ts))) return null;
  if (value.sessionId !== undefined && value.sessionId !== identity.sessionId) return null;
  if (value.source !== undefined && value.source !== identity.source) return null;
  const blocked = new Set([...foreignIds, ...privateIdentifiers(value)]);
  let redact: ((text: string) => string) | undefined;
  const safeRedact = (text: string): string => {
    try { redact ??= item => redactShareText(item, blocked); return redact(text); }
    catch { return CONTENT_HIDDEN; }
  };
  const result: ShareEvent = { eventId: opaqueId(value.eventId), ts: value.ts, source: safeRedact(identity.source) };
  for (const key of ["type", "kind", "role", "actorRole", "toolName", "toolStatus"] as const) {
    if (typeof value[key] === "string") result[key] = safeRedact(value[key] as string);
  }
  if (typeof value.actorName === "string") result.actorName = /^ctl:[^\s]+$/.test(value.actorName)
    ? "Person" : safeRedact(value.actorName).replace(/\s+/g, " ").trim();
  if (typeof value.content === "string") result.content = safeRedact(value.content);
  else if (value.content === null) result.content = null;
  if (typeof value.contentTruncated === "boolean") result.contentTruncated = value.contentTruncated;
  for (const key of ["messageId", "toolUseId"] as const) {
    if (typeof value[key] === "string") result[key] = opaqueId(value[key] as string);
  }
  return result;
}

export type ShareSummary =
  | { status: "ready"; summary: string; model: string; builtAt: string }
  | { status: "empty" | "unavailable" };

export function projectShareSummary(value: unknown, foreignIds: ReadonlySet<string>, ownSessionId?: string): ShareSummary {
  if (!record(value)) return { status: "unavailable" };
  if (ownSessionId && foreignSessionIds(value, ownSessionId).size > 0) return { status: "unavailable" };
  if (value.status === "empty") return { status: "empty" };
  if (value.status !== "ready" || typeof value.summary !== "string" || !value.summary.trim() ||
      typeof value.model !== "string" || !value.model.trim() ||
      typeof value.builtAt !== "string" || !Number.isFinite(Date.parse(value.builtAt))) return { status: "unavailable" };
  return { status: "ready", summary: redactShareText(value.summary, foreignIds),
    model: redactShareText(value.model, foreignIds), builtAt: value.builtAt };
}

/**
 * A full Pipeline analysis has derived metrics and model claims. If any source
 * evidence belongs to another session, suppress the whole result: removing a
 * reference alone cannot prove those derived statements remain accurate.
 */
export function projectShareAnalysis(value: unknown, identity: { sessionId: string; source: string }): { status: "ready"; result: RecordValue } | { status: "empty" | "unavailable" } {
  if (value === null) return { status: "empty" };
  if (!record(value) || !record(value.analysis) || value.analysis.sessionId !== identity.sessionId || value.analysis.source !== identity.source) {
    return { status: "unavailable" };
  }
  const foreign = foreignSessionIds(value, identity.sessionId);
  if (foreign.size > 0) return { status: "unavailable" };
  // Schema-derived allow-list, applied recursively before any value reaches a
  // recipient. Future Pipeline fields cannot silently cross this boundary.
  const allow = (item: unknown, rule: unknown): unknown => {
    if (rule === true) {
      if (item === null || typeof item === "number" || typeof item === "boolean") return item;
      return typeof item === "string" ? redactShareText(item) : undefined;
    }
    if (Array.isArray(rule)) return Array.isArray(item) ? item.map(entry => allow(entry, rule[0])) : undefined;
    if (!record(rule) || !record(item)) return undefined;
    return Object.fromEntries(Object.entries(rule).flatMap(([key, child]) => {
      if (!Object.hasOwn(item, key)) return [];
      const projected = allow(item[key], child);
      return projected === undefined ? [] : [[key, projected]];
    }));
  };
  const clone = allow(value, SHARE_ANALYSIS_ALLOWLIST) as RecordValue;
  if (!record(clone) || !record(clone.analysis)) return { status: "unavailable" };
  const analysis = clone.analysis as RecordValue;
  const evidence = analysis.evidence;
  if (record(evidence) && Array.isArray(evidence.references)) {
    const referenceIds = new Map<string, string>();
    const rawEvidence = (value.analysis as RecordValue).evidence as RecordValue;
    if (!record(rawEvidence) || !Array.isArray(rawEvidence.references) || rawEvidence.references.length !== evidence.references.length) {
      return { status: "unavailable" };
    }
    for (const ref of rawEvidence.references) {
      if (!record(ref) || typeof ref.id !== "string" || ref.sessionId !== identity.sessionId ||
          (ref.source !== undefined && ref.source !== identity.source) ||
          typeof ref.kind !== "string" || typeof ref.summary !== "string" ||
          (ref.detail !== null && typeof ref.detail !== "string") ||
          (ref.at !== null && typeof ref.at !== "string") || typeof ref.truncated !== "boolean") {
        return { status: "unavailable" };
      }
      referenceIds.set(ref.id, opaqueId(ref.id));
    }
    evidence.references = (evidence.references as RecordValue[]).map((ref) => ({
      id: referenceIds.get(ref.id as string), kind: ref.kind,
      at: ref.at, summary: redactShareText(ref.summary as string, foreign),
      detail: typeof ref.detail === "string" ? redactShareText(ref.detail, foreign) : null,
      truncated: ref.truncated, isError: ref.isError ?? null,
      toolCallId: typeof ref.toolCallId === "string" ? opaqueId(ref.toolCallId) : null,
    }));
    let unsupportedClaim = false;
    const rewriteClaims = (item: unknown): unknown => {
      if (Array.isArray(item)) return item.map(rewriteClaims);
      if (!record(item)) return item;
      return Object.fromEntries(Object.entries(item).map(([key, entry]) => [key,
        key === "evidenceIds" && Array.isArray(entry)
          ? entry.map(id => {
              const mapped = typeof id === "string" ? referenceIds.get(id) : null;
              if (!mapped) unsupportedClaim = true;
              return mapped;
            }).filter(Boolean)
          : key === "triggerEvidenceId" && typeof entry === "string"
            ? referenceIds.get(entry) ?? (unsupportedClaim = true, null)
          : (key === "supersededBy" || key === "id") && typeof entry === "string"
            ? opaqueId(entry)
          : rewriteClaims(entry)]));
    };
    clone.analysis = rewriteClaims(analysis);
    if (unsupportedClaim) return { status: "unavailable" };
  } else {
    return { status: "unavailable" };
  }
  const projected = clone.analysis as RecordValue;
  if (record(projected.metrics) && Array.isArray(projected.metrics.filesChanged)) {
    for (const file of projected.metrics.filesChanged) if (record(file) && typeof file.path === "string") file.path = "[file]";
  }
  const scrub = (item: unknown): unknown => {
    if (typeof item === "string") return redactShareText(item, foreign);
    if (Array.isArray(item)) return item.map(scrub);
    if (!record(item)) return item;
    return Object.fromEntries(Object.entries(item).map(([key, entry]) => [key, scrub(entry)]));
  };
  return { status: "ready", result: scrub(clone) as RecordValue };
}
