// Frozen pre-JSON transcript egress rules, used as a regression floor.
/** Issued credential classes. Keep this list aligned with prefix issuers in src/. */
const SHARE_REDACT_TOKEN_PREFIXES = [
  "sh_at_", "sh_hb_", "sh_rt_", "sh_wk_", "sh_sr_", "sh_ek_", "sh_wrk_enr_", "sh_wrk_",
  "sh_inv_", "sh_pr_", "sh_clicred_", "sh_dc_", "sh_fr_", "sh_lt_", "sh_ht_",
  "sh_dfi_", "sh_dfp_", "sh_el_", "sh_pv_", "sh_ps_", "sh_sk_", "sh_cb_",
  "rth_at_", "rth_rt_", "cld_at_", "mcp_at_", "mcp_rt_", "rc_seat_", "rc_claim_",
  "at_live_", "nt_live_", "fk_live_", "wh_live_",
] as const;

type MatcherNode = { next: Map<string, number>; fail: number; longest: number };

/** Replace all known private identifiers in one pass through the text. */
function redactIdentifiers(value: string, identifiers: ReadonlySet<string>): string {
  if (!identifiers.size) return value;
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
    output.push(value.slice(from, start), "[other session]");
    from = end;
  }
  output.push(value.slice(from));
  return output.join("");
}

const CREDENTIAL_BOUNDARY = String.raw`(?:(?<![A-Za-z0-9])|(?<=\\[nrt])|(?<=\\x1b\[[0-9;]{1,16}m)|(?<=\\u001b\[[0-9;]{1,16}m)|(?<=ESC\[[0-9;]{0,16}[mK])|(?<=%0[Aa])|(?<=%3[Dd])|(?<=\x1b\[[0-9;]{0,16}[mK]))`;
const PREFIXED = new RegExp(`${CREDENTIAL_BOUNDARY}(?:(?:${[...SHARE_REDACT_TOKEN_PREFIXES,
  "gh[pousr]_", "github_pat_", "rk_live_", "sk_live_", "sk_test_", "rk_test_",
  "npm_", "hf_", "whsec_"].join("|")})[A-Za-z0-9_-]{16,}|(?:sk-|xox[a-z]-|glpat-)[A-Za-z0-9_-]{16,}|(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])|AIza[A-Za-z0-9_-]{20,})`, "g");
const B64 = /^[A-Za-z0-9_-]{8,}$/;
const URLS = new RegExp(String.raw`${CREDENTIAL_BOUNDARY}[A-Za-z][A-Za-z0-9+.-]{0,20}://[^\s"'<>\\,]+`, "gi");
const QUERY_SECRET_VALUE = /[?&](token|key|password|secret|auth|api[_-]?key|access[_-]?token|refresh[_-]?token|X-Amz-Signature|X-Amz-Security-Token)=([^&#]*)/gi;
const SHARE_LINK = /((?:\/|\\{1,2}\/|%2f|%252f)?cloud(?:\/|\\{1,2}\/|%2f|%252f)shared(?:\/|\\{1,2}\/|%2f|%252f))([A-Za-z0-9_-]{16,})/gi;
const CONNECT_LINK = /((?:\/|\\{1,2}\/|%2f|%252f)?(?:cloud(?:\/|\\{1,2}\/|%2f|%252f))?connect(?:\/|\\{1,2}\/|%2f|%252f))([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/gi;
const ANSI_JWT = /(\x1b\[[0-9;]{1,16}m)eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g;
const QUOTED_PASSWORD = /((?:[A-Za-z0-9_-]{0,48})?(?:password|passwd|pwd)(?:\\{0,4}["'])?[ \t]{0,16}[:=][ \t]{0,16}\\{0,4})(["'])([^\r\n]{1,256}?)\2/gi;
const BASIC_AUTH = new RegExp(`${CREDENTIAL_BOUNDARY}authorization["']?[ \\t]{0,16}[:=][ \\t]{0,16}["']?Basic[ \\t]{1,16}[A-Za-z0-9+/=_-]+`, "gi");
const BEARER = new RegExp(`${CREDENTIAL_BOUNDARY}Bearer[ \\t]{1,16}[A-Za-z0-9._~+/-]{12,}`, "gi");
const KEY_VALUE = new RegExp(`${CREDENTIAL_BOUNDARY}([A-Za-z0-9_-]{0,48}(?:password|passwd|pwd|secret|token|key|authorization|_pass))(?:\\\\{0,4}["'])?[ \\t]{0,16}([:=])(?![=])[ \\t]{0,16}(\\\\{0,4}["']?)((?:\\\\(?!["'nrt])|[^\\s"',;}\\\\])+)`, "gi");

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

/** A second egress barrier: ingest scrubs strings individually and cannot see assembled secrets. */
export function redactLegacyShareText(value: string, foreignIds: ReadonlySet<string> = new Set()): string {
  let text = redactIdentifiers(value, foreignIds);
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
  return text
    .replace(SHARE_LINK, (_, path: string) => `${path}[redacted]`)
    .replace(CONNECT_LINK, (_, path: string) => `${path}[redacted]`)
    .replace(PREFIXED, "[credential]")
    .replace(ANSI_JWT, (_, lead: string) => `${lead}[credential]`)
    .replace(/[A-Za-z0-9_.-]+/g, hideJwts)
    .replace(BASIC_AUTH, "[credential]")
    .replace(BEARER, "Bearer [credential]")
    .replace(/(?:(?<![A-Za-z0-9])|(?<=\\[nrt]))((?:x-)?api-key)[ \t]{0,16}:[ \t]{0,16}["']?[^\s"',;}]+/gi,
      (_, key: string) => `${key}: [credential]`)
    .replace(/--(?:password|token|api-key)(?:=|[ \t]{1,16})(?:"[^"\r\n]{1,4096}"|'[^'\r\n]{1,4096}'|[^\s"',;]{1,4096})/gi, "[credential]")
    .replace(/(^|[ \t])(-u[ \t]{1,16})("[^":\r\n]{1,128}:[^"\r\n]{1,4096}"|'[^':\r\n]{1,128}:[^'\r\n]{1,4096}'|[^\s:"',;]{1,128}:[^\s"',;]{1,4096})/g,
      (match, lead: string, flag: string, value: string) => /^\d+:\d+$/.test(value) ? match : `${lead}${flag}[credential]`)
    .replace(/--user(?:=|[ \t]{1,16})([A-Za-z0-9_.-]{1,128}):[^\s"',;]{1,4096}/gi,
      (_, user: string) => `--user ${user}:[credential]`)
    .replace(/\b((?:Set-)?Cookie:)[ \t]{0,16}[^\r\n]{1,4096}/gi,
      (_, key: string) => `${key} [credential]`)
    .replace(/\bauthorization[ \t]{0,16}:[ \t]{0,16}token[ \t]{1,16}[^\s"',;}]+/gi, "Authorization: token [credential]")
    .replace(/(?:(?<![A-Za-z0-9])|(?<=\\[nrt]))(?:X-Amz-Signature|X-Amz-Security-Token)=[^\s"',;}]+/gi, "[credential]")
    .replace(QUOTED_PASSWORD, (_, lead: string, quote: string) => `${lead}${quote}[credential]${quote}`)
    .replace(KEY_VALUE,
      (match, key: string, separator: string, quote: string, secret: string) => {
        if ((!quote && /^[{[]/.test(secret)) ||
            (!quote && /^(?:token|secret)$/i.test(key) && /^[A-Za-z_$][A-Za-z0-9_$.]*\(/.test(secret)) ||
            /^(?:process\.env\.|os\.environ\b)/.test(secret) || /^(?:string|boolean|z\.string\(\))$/.test(secret)) return match;
        if (/^key$/i.test(key) && !quote && /^[a-z]{1,8}$/i.test(secret)) return match;
        if (!quote && /^(?:primary|foreign|public|sort|partition|composite|unique)_key$|^max_tokens?$/i.test(key) && secret.length < 16) return match;
        if (!quote && !/(?:password|passwd|pwd)$/i.test(key) && /^[A-Za-z_$]+(?:\??\.[A-Za-z_$]+)+$/.test(secret)) return match;
        if (/^(?:token|secret)$/i.test(key) && !quote && !match.startsWith(`${key}=`) &&
            (secret.length < 12 || (secret.length < 24 && /^[A-Za-z_$.]+$/.test(secret) && /[A-Z_$.]/.test(secret)))) return match;
        if (/^password$/i.test(key) && separator === ":" && !quote && /^(?:string|click)$/i.test(secret)) return match;
        return "[credential]";
      })
    .replace(/(?:[A-Za-z]:\\{1,2}Users\\{1,2}[^\\\s"'<>]+|\/Users\/[^/\s"'<>]+|\/home\/[^/\s"'<>]+|-Users-[^-\/\\\s"'<>]+)/g, "~")
    .replace(/(?:(?<![A-Za-z0-9])|(?<=\\[nrt]))connect_id["']?[ \t]{0,16}[:=][ \t]{0,16}["']?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, "connect_id=[redacted]")
    .replace(/\broom[ \t]{1,16}[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, "room [redacted]");
}

