import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Ajv2020 } from "ajv/dist/2020.js";
import YAML from "yaml";
import { SHARE_ANALYSIS_ALLOWLIST } from "../src/sessions/share-analysis-allowlist.js";
import { SHARE_REDACT_TOKEN_PREFIXES, foreignSessionIds, projectShareAnalysis, projectShareEvent, projectShareSummary, redactShareText } from "../src/sessions/share-egress.js";
import { redactLegacyShareText } from "../src/sessions/share-egress-legacy.js";

const own = { sessionId: "root-session", source: "codex" };
const child = "child-session-secret";
// These CPU limits leave room for slow runners; linear growth is tested separately, while quadratic work would take minutes.
const SLOW_RUNNER_CPU_MS = 6_000;

test("channel reply keys are redacted from hints and follow-up tool arguments before sharing", () => {
  const secret = `rcc1_${"ab".repeat(16)}`;
  const reply = { tool: "post_relay_channel", arguments: { channel: "team", thread_id: "42", channel_key: secret } };
  for (const input of [`Keep this proof private: ${secret}`, JSON.stringify({ reply }), JSON.stringify({ arguments: reply.arguments })]) {
    const out = redactShareText(input);
    assert.equal(out.includes(secret), false);
    assert.match(out, /credential|redacted/);
  }
});

test("event projection preserves the credential floor across JSON escapes", () => {
  const secret = "q7Zk2Lm9Xw4Rt8Vb";
  const foreign = "foreign-session-secret-123";
  const escaped = ["\\u0022", "\\u000a", "\\u003d", "\\n"];
  const wrappers = [(text: string) => text, (text: string) => `log {"c":"${text}"} end`,
    (text: string) => JSON.stringify({ output: `{"c":"${text}"}` })];
  for (const escape of escaped) for (const wrap of wrappers) {
    const content = wrap(`password=ab${escape}${secret}`);
    if (redactLegacyShareText(content).includes(secret)) continue;
    const event = projectShareEvent({ eventId: "e", ts: "2026-01-01T00:00:00Z",
      sessionId: own.sessionId, source: own.source, content }, own, new Set());
    assert.ok(event && !event.content?.includes(secret), `escaped credential leaked: ${content}`);
  }
  for (const content of [
    JSON.stringify({ output: `token=ab\\u0022${foreign}tail` }),
    `log {"output":"password=ab\\u0022${foreign}tail"} end`,
  ]) {
    const event = projectShareEvent({ eventId: "e", ts: "2026-01-01T00:00:00Z",
      sessionId: own.sessionId, source: own.source, content }, own, new Set([foreign]));
    assert.ok(event && !event.content?.includes(foreign), `foreign identifier leaked: ${content}`);
    assert.ok(!event.content?.includes(`${foreign}tail`), `partly hidden value leaked: ${content}`);
  }
});

test("transcript projection retains the legacy redaction floor across fixed fuzz seeds", () => {
  const secrets = ["Zq7SECRETzq91KmPtRw28", "hunter2", "p@ss!w0rd#9", "a/b+c9=="];
  const names = ["password", "API_KEY", "token", "Cookie", "Authorization", "--api-key", "--secret-key"];
  const separators = ["=", ":", " : ", " = ", " \"", ": \"", "=>", "\t"];
  const leads = ["", "log ", "[", "(", "'", "curl -H \"", "export ", "\\n"];
  const middles = ["", "Bearer ", "Basic ", "a=1; ", "{}", "[1]", "\"", "'", "\\r"];
  const tails = ["", " ", "\"", "'", ";", "}", "]", " end", "\\n"];
  const wraps = [(value: string) => value, (value: string) => JSON.stringify({ output: value }),
    (value: string) => `log ${JSON.stringify({ output: value })} tail`];
  for (const seed of [1, 2, 3]) {
    let state = seed;
    const pick = <T>(items: readonly T[]): T => {
      state ^= state << 13; state >>>= 0;
      state ^= state >>> 17;
      state ^= state << 5; state >>>= 0;
      return items[state % items.length]!;
    };
    for (const secret of secrets) {
      for (let index = 0; index < 2_000; index++) {
        const text = pick(wraps)(`${pick(leads)}${pick(names)}${pick(separators)}${pick(middles)}${secret}${pick(tails)}`);
        if (redactLegacyShareText(text).includes(secret)) continue;
        const projected = projectShareEvent({ eventId: "e", ts: "2026-01-01T00:00:00Z",
          sessionId: own.sessionId, source: own.source, content: text }, own, new Set());
        assert.ok(projected && !projected.content?.includes(secret), `legacy regression for seed ${seed}: ${text}`);
      }
    }
  }
});

test("the transcript egress floor cannot grow a large page beyond twice its input", () => {
  const content = "pwd=a ".repeat(200_000);
  const projected = projectShareEvent({ eventId: "e", ts: "2026-01-01T00:00:00Z",
    sessionId: own.sessionId, source: own.source, content }, own, new Set());
  assert.ok(projected && typeof projected.content === "string");
  assert.ok(projected.content.length <= content.length * 2);
  assert.ok(!projected.content.includes("pwd=a"));
});

test("share text scrubber stays bounded on hostile one MiB inputs and covers link and credential forms", () => {
  const mib = 1024 * 1024;
  const cases = [
    "http://".repeat(150_000).slice(0, mib),
    "-----BEGIN PRIVATE KEY-----".repeat(43_000).slice(0, mib),
    ('{"url":"https://example.test/path","next":"http://example.test/a"},').repeat(20_000).slice(0, mib),
    ...["a-", "eyJabcdefgh-", "abcdefgh.", "sh_a_", "token=", "/home/", "abcdef0123456789_-",
      "-eyJ", "sh_at_", "sh_at_abc-", "-sk-", "Basic ", "\\npassword=", "postgres://",
      "cloud%252Fshared%252F", "-----BEGIN PRIVATE KEY-----", "http://a:", "https://a.b/?x&",
      "https://a.b/connect/", "password ", "password:", "password=\t\t", "secret=a(",
      "token=aaaaaaaaaaaaaaaaaaaaaaa ", "eyJaaaaaaaa.", "eyJaaaaa.aaaaaaaa.", "xoxb-a ",
      "authorization: Basic", "authorization:Basic \t", "\\/connect\\/", "/cloud/",
      "C:\\Users\\", "AKIA", "Bearer ", "_eyJ", "sh_at_aaaaaaaaaaaaaaa."].map(part => part.repeat(Math.ceil(mib / part.length)).slice(0, mib)),
  ];
  redactShareText("http://example.test a- eyJabcdefgh- token=abc");
  for (const hostile of cases) {
    const half = hostile.slice(0, mib / 4);
    const double = hostile.slice(0, mib / 2);
    redactShareText(hostile); // Warm up the shape before measuring growth.
    const halfTimes: number[] = [];
    const doubleTimes: number[] = [];
    for (let run = 0; run < 3; run++) {
      const halfStart = process.cpuUsage();
      redactShareText(half);
      const halfUsage = process.cpuUsage(halfStart);
      halfTimes.push((halfUsage.user + halfUsage.system) / 1000);
      const doubleStart = process.cpuUsage();
      redactShareText(double);
      const doubleUsage = process.cpuUsage(doubleStart);
      doubleTimes.push((doubleUsage.user + doubleUsage.system) / 1000);
    }
    const halfMs = Math.min(...halfTimes);
    const doubleMs = Math.min(...doubleTimes);
    assert.ok(doubleMs < Math.max(halfMs * 5, 100), `scrubber growth must stay bounded for ${hostile.slice(0, 18)} (${halfMs.toFixed(1)} to ${doubleMs.toFixed(1)} ms)`);
  }
  const secrets = [
    "https://elsewhere.test/cloud/shared/AbCd0123456789_-", "https://elsewhere.test/connect/00000000-0000-4000-8000-000000000123",
    "https://elsewhere.test/cloud/connect/00000000-0000-4000-8000-000000000456", "sh_wrk_enr_abcdefghijklmnop",
    "https:\\/\\/elsewhere.test\\/cloud\\/shared\\/AbCd0123456789_-",
    "rth_at_abcdefghijklmnop", "rc_seat_abcdefghijklmnop", "rc_claim_abcdefghijklmnop",
    "github_pat_abcdefghijklmnop", "xoxb-abcdefghijklmnop", "rk_live_abcdefghijklmnop", "sk_live_abcdefghijklmnop",
    "AWS_SECRET_ACCESS_KEY=abcdefghijklmnop", '"password":"json-secret-value"', "apiKey=abcdefghijklmnop",
    "eyJabcdefgh.abcdefghijk.abcdefghijk",
  ];
  for (const secret of secrets) assert.ok(!redactShareText(secret).includes(secret), `failed to scrub ${secret.slice(0, 18)}`);
  assert.equal(redactShareText("https://example.test/path?token=abc123"), "[credential-bearing remote]");
  assert.equal(projectShareEvent({ eventId: "one", ts: "2026-12-16T00:00:00Z" },
    { sessionId: own.sessionId, source: "sh_at_abcdefghijklmnop" }, new Set())?.source, "[credential]");
});

test("share scrubber catches secrets beside punctuation, in JSON and in URL paths", () => {
  const secrets = [
    `ghp_${"A".repeat(24)}`, `github_pat_${"A".repeat(24)}`, `sk-${"A".repeat(24)}`,
    `sk_live_${"A".repeat(24)}`, `rk_live_${"A".repeat(24)}`, `xoxb-${"A".repeat(24)}`,
    `AKIA${"A".repeat(16)}`, `sh_at_${"A".repeat(24)}`, `rc_seat_${"A".repeat(24)}`,
    `rc_own_${"A".repeat(24)}`,
    `eyJabcdefgh.${"A".repeat(24)}.${"A".repeat(24)}`,
  ];
  for (const secret of secrets) {
    for (const surrounding of [
      secret, `${secret}.`, `${secret}...`, `${secret}.txt`, `-${secret}`, `.${secret}`,
      `key-${secret}`, `MY_${secret}`, `{"value":"${secret}"}`, `https://example.test/path/${secret}/tail`,
    ]) {
      assert.ok(!redactShareText(surrounding).includes(secret), `leaked ${secret.slice(0, 12)} in ${surrounding.slice(0, 32)}`);
    }
  }
  for (const secret of [
    "token=abcdef123456789012", `secret = ${"a".repeat(26)}`,
    "Authorization: Basic dXNlcjpwYXNzd29yZA==",
  ]) assert.ok(!redactShareText(secret).includes(secret), `leaked ${secret.slice(0, 20)}`);
  for (const plain of [
    "token = getAccessToken()", "the basic authentication flow", "risk-management-configuration-file",
  ]) assert.equal(redactShareText(plain), plain);
});

test("share scrubber covers escaped and compound credentials without erasing ordinary text", () => {
  const uuid = "00000000-0000-4000-8000-000000000123";
  const access = `sh_at_${"A".repeat(24)}`;
  const jwt = `eyJabcdefgh.${"A".repeat(24)}.${"A".repeat(24)}`;
  const esc = (value: string) => JSON.stringify({ output: value });
  const attackSecrets = [
    `ghp_${"aB3".repeat(12)}`, access, `rc_seat_${"aB3".repeat(12)}`,
    `sk-${"aB3".repeat(12)}`, jwt, `AKIA${"A1B2".repeat(4)}`,
  ];
  for (const secret of attackSecrets) {
    for (const text of [esc(`line\n${secret}`), esc(`x\t${secret}`), `\x1b[32m${secret}\x1b[0m`]) {
      assert.ok(!redactShareText(text).includes(secret), `leaked attack-list secret ${secret.slice(0, 8)}`);
    }
  }
  for (const boundary of ["\\n", "\\r", "\\t", "\x1b[31m"]) {
    for (const secret of [access, `password=${"A".repeat(20)}`, `Bearer ${"A".repeat(24)}`, jwt]) {
      assert.ok(!redactShareText(`${boundary}${secret}`).includes(secret), `leaked after ${JSON.stringify(boundary)}`);
    }
  }
  for (const secret of [
    "DB_PASSWORD=abcdefghijk", "GITHUB_TOKEN=abcdefghijk", "OPENAI_API_KEY=abcdefghijk",
    "SECRET_KEY=abcdefghijk", "CLIENT_SECRET=abcdefghijk", "AWS_SESSION_TOKEN=abcdefghijk",
    "client_secret=abcdefghijk", "clientSecret=abcdefghijk", "private_key=abcdefghijk",
    String.raw`\"password\":\"abcdefghijk\"`,
    JSON.stringify(JSON.stringify({ password: "hun" + "ter2".repeat(2) })),
    "postgres://user:password@host/db", "mysql://user:password@host/db",
    "redis://user:password@host/db", "mongodb+srv://user:password@host/db",
    "amqp://user:password@host/db",
    `cloud%2Fshared%2F${"A".repeat(43)}`, `cloud%252Fshared%252F${"A".repeat(43)}`,
    `cloud%2Fconnect%2F${uuid}`, `cloud%252Fconnect%252F${uuid}`,
    `at_live_${"A".repeat(24)}`, `nt_live_${"A".repeat(24)}`,
    `fk_live_${"A".repeat(24)}`, `wh_live_${"A".repeat(24)}`,
    `ASIA${"A".repeat(16)}`, `AIza${"A".repeat(30)}`, `npm_${"A".repeat(24)}`,
    `glpat-${"A".repeat(24)}`, `hf_${"A".repeat(24)}`,
    `sk_test_${"A".repeat(24)}`, `rk_test_${"A".repeat(24)}`,
    `whsec_${"A".repeat(24)}`, "X-Amz-Signature=abcdef0123456789",
    "X-Amz-Security-Token=abcdef0123456789", "pwd=abcdefgh",
    `connect_id=${uuid}`, `room ${uuid}`,
  ]) assert.ok(!redactShareText(secret).includes(secret), `leaked ${secret.slice(0, 32)}`);
  assert.ok(!redactShareText("-----BEGIN PRIVATE KEY-----\n" + "A".repeat(64)).includes("A".repeat(64)));
  for (const plain of [
    "src/connect/store.ts", "password: string", "password: z.string()", "Reset password: click",
    '"-----BEGIN PRIVATE KEY-----" ordinary text', "the basic authentication flow",
    "risk-management-configuration-file", "https://example.test/connect/connect-id-123",
    "import x from './connect/sender.js'", "docs at https://docs.test/connect/getting-started",
    '"password": { "type": "string" }', "if (password === other)", "secret: boolean",
    "https://x.test/?key=home", "git@github.com:o/r.git", "https://medium.test/@jane/post",
    "ssh://git@github.com/o/r.git", '"token": "string"', "task-management-for-everyone-today",
    "disk-usage-of-the-whole-system", "risk-aaaaaaaaaaaaaaaaaaaaaaaa",
    "token=process.env.GITHUB_TOKEN", "api_key=os.environ",
  ]) assert.equal(redactShareText(plain), plain);
  assert.equal(redactShareText("/home/runner/work"), "~/work");
  const codeWithKeyHeader = "const k = s.startsWith('-----BEGIN PRIVATE KEY-----');\nreturn doThings();\nmore code";
  assert.equal(redactShareText(codeWithKeyHeader), codeWithKeyHeader);
  assert.ok(!redactShareText("C:\\Users\\alice\\project").includes("alice"));
  assert.ok(!redactShareText(JSON.stringify("C:\\Users\\alice\\project")).includes("alice"));
  assert.ok(!redactShareText("-Users-alice-project").includes("alice"));
});

test("share scrubber covers API headers and command credentials without erasing schema fields", () => {
  const secret = "aB3".repeat(8);
  for (const text of [
    `x-api-key: ${secret}`, `api-key: ${secret}`, `\\napi-key: ${secret}`,
    `--password ${secret}`, `--password=${secret}`, `--password "${secret} with spaces"`,
    `curl -u user:${secret}`, `curl -u "user:${secret} with spaces"`,
    `Cookie: session=${secret}`, `Cookie: session="${secret}"`,
    `Cookie: session=${secret}; other=x`, `Set-Cookie: session=${secret}; Path=/`,
    `--token ${secret}`, `--api-key ${secret}`, `--user alice:${secret}`,
    `DB_PASS=${secret}`, `POSTGRES_PASS=${secret}`, `Authorization: token ${secret}`,
    `API_KEY=a1b2c3d4e5f6`, `api_key=${secret}`, `access_token=${secret}`,
    `STRIPE_KEY=${secret}`, `SLACK_TOKEN=${secret}`, `ADMIN_TOKEN=${secret}`,
    `ENCRYPTION_KEY=${"a".repeat(24)}`,
  ]) assert.ok(!redactShareText(text).includes(secret), `leaked credential in ${text.slice(0, 24)}`);
  for (const plain of ["primary_key: id", "foreign_key: user_id", "max_token: 4096", "docs?token=", "docker run -u 1000:1000"]) {
    assert.equal(redactShareText(plain), plain);
  }
  assert.equal(redactShareText(`primary_key: "${secret}"`).includes(secret), false);
  assert.equal(redactShareText(`max_token: ${"aB3".repeat(6)}`).includes("aB3".repeat(6)), false);
});

test("JSON headers, argument arrays and escaped CLI flags hide values without swallowing adjacent fields", () => {
  const secret = "A1b".repeat(10);
  const cases = [
    JSON.stringify({ c: `x --token "${secret}"`, keep: "ordinary" }),
    JSON.stringify({ c: `line\n--token "${secret}"`, keep: "ordinary" }),
    JSON.stringify({ Cookie: `sid=${secret}`, keep: "ordinary" }),
    JSON.stringify({ "Set-Cookie": [`sid=${secret}`, `other=${secret}`], keep: "ordinary" }),
    JSON.stringify({ Authorization: `token ${secret}`, keep: "ordinary" }),
    JSON.stringify({ argv: ["--token", secret], keep: "ordinary" }),
    JSON.stringify({ c: `--user "name:${secret}"`, keep: "ordinary" }),
    ...["--github-token", "--access-token", "--db-password", "--client-secret", "--aws-secret"]
      .flatMap(flag => [JSON.stringify({ c: `${flag} "${secret}"`, keep: "ordinary" }),
        JSON.stringify({ argv: [flag, secret], keep: "ordinary" })]),
  ];
  for (const input of cases) {
    const output = redactShareText(input);
    assert.ok(!output.includes(secret), `JSON credential leaked: ${input.slice(0, 60)}`);
    assert.ok(output.includes('"keep":"ordinary"'), `adjacent JSON field was lost: ${output.slice(0, 80)}`);
  }
  for (const nested of [
    JSON.stringify(JSON.stringify({ Cookie: `sid=${secret}`, keep: "ordinary" })),
    JSON.stringify(JSON.stringify({ "Set-Cookie": [`sid=${secret}`], keep: "ordinary" })),
    JSON.stringify(JSON.stringify({ Authorization: `token ${secret}`, keep: "ordinary" })),
    JSON.stringify(JSON.stringify({ c: `--token "${secret}"`, keep: "ordinary" })),
    JSON.stringify(JSON.stringify({ argv: ["--token", secret], keep: "ordinary" })),
  ]) {
    const output = redactShareText(nested);
    assert.ok(!output.includes(secret), `escaped JSON credential leaked: ${nested.slice(0, 70)}`);
    assert.ok(output.includes("ordinary"), `escaped JSON field after credential was lost: ${output.slice(0, 120)}`);
  }
  assert.ok(!redactShareText(`API_KEY=abcdef.ghijkl`).includes("abcdef.ghijkl"));
  assert.ok(!redactShareText("token: abc123").includes("abc123"));
  assert.ok(!redactShareText("curl -u 1234:98765432").includes("1234:98765432"));
  for (const plain of ["docker run -u 1000:1000", "docker exec sample -u 1000:1000",
    "token = config.accessToken", "secret = get_access_token", "primary_key: id"]) {
    assert.equal(redactShareText(plain), plain);
  }
  const hostile = JSON.stringify({ c: `line\n--token "${secret}"`, keep: "ordinary" });
  const fourMiB = hostile.repeat(Math.ceil(4 * 1024 * 1024 / hostile.length)).slice(0, 4 * 1024 * 1024);
  redactShareText(fourMiB.slice(0, 4096));
  const start = process.cpuUsage();
  redactShareText(fourMiB);
  const used = process.cpuUsage(start);
  assert.ok((used.user + used.system) / 1000 < 5000, "four MiB JSON redaction must stay bounded");
});

test("quoted Cookie and curl credentials remain hidden", () => {
  const secret = "A1b".repeat(10);
  const cases = [
    `curl -H "Cookie: a=b; sid=${secret}" --next ordinary`,
    JSON.stringify({ c: `curl -H "Cookie: sid=${secret}" x`, keep: "ordinary" }),
    JSON.stringify(JSON.stringify({ c: `curl -H "Cookie: sid=${secret}" x`, keep: "ordinary" })),
    JSON.stringify({ c: `x -u "bob:${secret}"`, keep: "ordinary" }),
    JSON.stringify(JSON.stringify({ c: `x -u "bob:${secret}"`, keep: "ordinary" })),
  ];
  for (const input of cases) {
    const output = redactShareText(input);
    assert.ok(!output.includes(secret), `credential leaked: ${input.slice(0, 80)}`);
  }
  assert.equal(redactShareText(`Cookie: sid=${secret}\\nordinary`), "Cookie: [credential]");
  for (const plain of ["apiKey = config.apiKey", "accessToken: session.accessToken", "token = config.accessToken"]) {
    assert.equal(redactShareText(plain), plain);
  }
  assert.ok(!redactShareText("API_KEY=abcdef.ghijkl").includes("abcdef.ghijkl"));
  const hostile = `curl -H "Cookie: sid=${secret}" ordinary`;
  const fourMiB = hostile.repeat(Math.ceil(4 * 1024 * 1024 / hostile.length)).slice(0, 4 * 1024 * 1024);
  redactShareText(fourMiB.slice(0, 4096));
  const start = process.cpuUsage();
  redactShareText(fourMiB);
  const used = process.cpuUsage(start);
  assert.ok((used.user + used.system) / 1000 < 5000, "four MiB Cookie redaction must stay bounded");
});

test("plain headers include written-out line escapes until the real line end", () => {
  const secret = "A1b".repeat(12);
  for (const header of ["Cookie: theme=light", "Set-Cookie: theme=light", "Authorization: Bearer prefix"]) {
    for (const escape of ["\\n", "\\r"]) {
      const input = `${header}${escape}  session=${secret}\nnext ordinary`;
      const output = redactShareText(input);
      assert.ok(!output.includes(secret), `${header} ${escape} leaked`);
      assert.ok(output.includes("next ordinary"), `${header} swallowed a real next line`);
    }
  }
});

test("fixed-seed differential fuzz retains the pre-JSON credential floor", () => {
  const secret = "Zq7" + "SECRET" + "zq91KmPtRw28";
  const names = ["password", "API_KEY", "apiKey", "token", "Cookie", "Authorization", "--password", "--token", "--api-key", "--user", "-u", "private_key"];
  const separators = ["=", ":", " : ", " = ", " ", "=\"", ": \"", "=>", "\t"];
  const leads = ["", " ", "x ", "\n", "log ", "{", "[", "(", "\"", "'", "curl -H \"", "\\n", "\\r"];
  const middle = ["", "Bearer ", "token ", "a=1; ", "{}", "[1]", "\"", "'", ";", " ", "\n", "\\n", "\\r"];
  const tails = ["", " ", "\"", "'", ";", "}", "]", " end", "\n", "\\n"];
  const wraps = [(text: string) => text, (text: string) => JSON.stringify({ output: text }),
    (text: string) => `log ${JSON.stringify({ output: text })} end`];
  for (const seed of [1, 2, 3, 7, 11]) {
    let state = seed;
    const pick = <T>(values: T[]): T => {
      state ^= state << 13; state >>>= 0;
      state ^= state >>> 17;
      state ^= state << 5; state >>>= 0;
      return values[state % values.length]!;
    };
    for (let index = 0; index < 2_000; index++) {
      const input = pick(wraps)(pick(leads) + pick(names) + pick(separators) + pick(middle) + secret + pick(tails));
      const old = redactLegacyShareText(input);
      const current = redactShareText(input);
      if (!old.includes(secret)) assert.ok(!current.includes(secret), `seed ${seed}, case ${index}: ${JSON.stringify(input)}`);
    }
  }
});

test("large numeric transcript arrays do not expand beyond the input", () => {
  const input = `[${Array.from({ length: 500_000 }, (_, index) => index % 100_000).join(",")}]`;
  assert.ok(input.length > 2_000_000);
  assert.ok(redactShareText(input).length <= input.length * 2);
});

test("main redaction floor covers bracketed credentials and structured text", () => {
  const secret = "hunter2" + "SECRET";
  const keyBody = "Ab3/".repeat(16);
  const foreign = "proj[1]alpha9";
  const cases = [
    `(--token ${secret})`, `[--token ${secret}]`, `args:--token ${secret}`,
    `password=abc[1]${secret}`, `--token ab[1]${secret}`, `curl -u me:a[1]${secret} x`,
    `postgres://app:a[1]${secret}@db.test/x`, `https://api.test/x?ids[0]=1&auth=${secret}`,
    `curl -H "Cookie: a="x"; sid=${secret}"`, `Cookie: p=C:\\new; sid=${secret}`,
    `{"a":1,"password":["${secret}"],"b":`,
    `{"a":1,"Set-Cookie":["sid=${secret}"],"b":`,
    `token[0]=${secret}`, `cfg["password"] = "${secret}"`, `$db['password'] = '${secret}'`,
    `app[123]: -----BEGIN PRIVATE KEY-----\napp[123]: ${keyBody}\napp[123]: -----END PRIVATE KEY-----`,
  ];
  for (const input of cases) assert.ok(!redactShareText(input).includes(secret), input);
  for (const input of [
    JSON.stringify(["-----BEGIN PRIVATE KEY-----", keyBody, "-----END PRIVATE KEY-----"]),
    JSON.stringify({ lines: ["-----BEGIN PRIVATE KEY-----", keyBody, "-----END PRIVATE KEY-----"] }),
  ]) assert.ok(!redactShareText(input).includes(keyBody), input);
  for (const input of [
    `{"key":"sesame"}`, `{"primary_key":"sesame"}`, `{"public_key":"sesame"}`, `{"max_token":"sesame"}`,
  ]) assert.ok(!redactShareText(input).includes("sesame"), input);
  for (const input of [
    JSON.stringify(["Cookie:", `sid=${secret}`]), JSON.stringify({ "Cookie:": `sid=${secret}` }),
    JSON.stringify({ relay_connect_id: "11111111-1111-4111-8111-111111111111" }),
  ]) assert.ok(!redactShareText(input).includes(input.includes("11111111") ? "11111111" : secret), input);
  assert.ok(!redactShareText(JSON.stringify({ child: 987654321012 }), new Set(["987654321012"])).includes("987654321012"));
  assert.ok(!redactShareText(`x ${foreign} y`, new Set([foreign])).includes(foreign));
});

test("Share redaction covers nested headers and dotted passwords without erasing code", () => {
  const secret = "A1b".repeat(10);
  for (const password of ["password=hello.world", "password: hello.world", "pwd=hello.world", "passwd=correct.horse.battery"]) {
    assert.ok(!redactShareText(password).includes("world") && !redactShareText(password).includes("battery"), password);
  }
  for (const input of [
    JSON.stringify(["-H", `Cookie: sid=${secret}`]),
    JSON.stringify({ c: `GET /\nCookie: sid=${secret}`, keep: "ordinary" }),
    JSON.stringify({ Cookie: `a="x"; sid=${secret}`, keep: "ordinary" }),
    JSON.stringify(JSON.stringify({ Cookie: `a="x"; sid=${secret}`, keep: "ordinary" })),
    JSON.stringify({ "Set-Cookie": ["a]b", `sid=${secret}`], keep: "ordinary" }),
    JSON.stringify(JSON.stringify({ "Set-Cookie": ["a]b", `sid=${secret}`], keep: "ordinary" })),
    `{'Cookie': 'sid=${secret}', 'keep':'ordinary'}`,
    `{'Authorization': 'token ${secret}', 'keep':'ordinary'}`,
    `--user "me:${secret} two words"`,
    `--user "me@host:${secret}"`,
    JSON.stringify({ c: `--user "me:${secret} two words"`, keep: "ordinary" }),
    `x --password "a\\b${secret}"`,
    JSON.stringify({ argv: ["-u", `me:${secret}`], keep: "ordinary" }),
    JSON.stringify({ argv: ["--user", `me:${secret}`], keep: "ordinary" }),
    `--access_token ${secret}`, `--secret-key ${secret}`, `--aws-secret-access-key ${secret}`,
    `--s3-token ${secret}`, `--cookie "sid=${secret}"`,
    `docker exec web curl -u 1234:${secret}`,
  ]) {
    const output = redactShareText(input);
    assert.ok(!output.includes(secret), `credential leaked: ${input.slice(0, 90)}`);
    if (input.includes("keep")) assert.ok(output.includes("ordinary"), `following text lost: ${output.slice(0, 100)}`);
    if (input.startsWith('{"') || input.startsWith('["') || input.startsWith('"{')) {
      const parsed = JSON.parse(output);
      if (typeof parsed === "string") JSON.parse(parsed);
    }
  }
  for (const plain of [
    "apiKey: config.apiKey", "accessToken: session.accessToken", "const refreshToken = body.refreshToken",
    "--max-token 4000", "docker run -u 1000:1000", "docker exec web -u 1000:1000",
  ]) assert.equal(redactShareText(plain), plain);
  for (const input of ["token=abcdef.ghijkl", "apikey=abcdef.ghijkl"]) {
    assert.ok(!redactShareText(input).includes("abcdef.ghijkl"), input);
  }
  const malformed = '"Cookie": ['.repeat(Math.ceil(4 * 1024 * 1024 / 11)).slice(0, 4 * 1024 * 1024);
  const start = process.cpuUsage();
  redactShareText(malformed);
  const used = process.cpuUsage(start);
  assert.ok((used.user + used.system) / 1000 < 5000, "malformed header arrays must remain linear");
});

test("Share JSON projection hides long credentials through six encoding layers", () => {
  const longSecret = "A1b".repeat(1_667);
  for (const secret of [longSecret, `sh_at_${"A1b".repeat(12)}`, `eyJabcdefgh.${"A1b".repeat(12)}.${"A1b".repeat(12)}`]) {
    const containers: Array<Record<string, unknown>> = [
      { Cookie: `sid=${secret}`, keep: "ordinary" },
      { "Set-Cookie": [`a]b`, `sid=${secret}`], keep: "ordinary" },
      { Authorization: `Bearer ${secret}`, keep: "ordinary" },
      { "Proxy-Authorization": `Basic ${secret}`, keep: "ordinary" },
      { argv: ["--token", secret], keep: "ordinary" },
      { command: `--token "${secret}"`, keep: "ordinary" },
      { password: secret, keep: "ordinary" },
    ];
    for (const container of containers) {
      let encoded = JSON.stringify(container);
      for (let layers = 0; layers <= 6; layers++) {
        const output = redactShareText(encoded);
        assert.ok(!output.includes(secret), `credential leaked through ${layers} JSON layers`);
        let parsed: unknown = JSON.parse(output);
        for (let i = 0; i < layers; i++) parsed = JSON.parse(parsed as string);
        assert.equal((parsed as Record<string, unknown>).keep, "ordinary");
        encoded = JSON.stringify(encoded);
      }
    }
  }
  for (const text of [
    `--token "${longSecret}" ordinary`,
    `curl -H 'Cookie: sid=${longSecret}' --next ordinary`,
    `curl -u "user:${longSecret}" --next ordinary`,
    `password="${longSecret} with spaces" ordinary`,
  ]) {
    const output = redactShareText(text);
    assert.ok(!output.includes(longSecret));
    assert.ok(output.includes("ordinary"));
  }
  const unchanged = ' { "note" : "ordinary", "keep" : 1 } ';
  assert.equal(redactShareText(unchanged), unchanged);
  assert.ok(!redactShareText(JSON.stringify({ output: child, keep: "ordinary" }), new Set([child])).includes(child));
  assert.ok(!redactShareText(`{"Cookie":"sid=${longSecret}`).includes(longSecret));
  let deep: unknown = { token: longSecret };
  for (let i = 0; i < 10; i++) deep = { nested: deep };
  const deepOutput = redactShareText(JSON.stringify(deep));
  assert.ok(!deepOutput.includes(longSecret));
  assert.ok(deepOutput.includes("[content hidden]"));
  const many = JSON.stringify({ items: Array(50_100).fill("ordinary"), token: longSecret });
  const manyOutput = redactShareText(many);
  assert.ok(!manyOutput.includes(longSecret));
  assert.ok(manyOutput.includes('"ordinary"'));
  JSON.parse(manyOutput);
});

test("Share JSON projection scrubs object keys and named values without dropping neighbours", () => {
  const token = `ghp_${"A1b".repeat(12)}`;
  const otherToken = `ghp_${"B2c".repeat(12)}`;
  const session = "foreign-session-id-123";
  const link = `https://example.test/cloud/shared/${"A1b".repeat(12)}`;
  const uuid = "00000000-0000-4000-8000-000000000123";
  const oldRuleFixtures = [
    `/Users/sara/project/file.ts`, session, token, link,
    `https://example.test/connect/${uuid}`, `sh_at_${"A1b".repeat(12)}`,
    `rc_seat_${"A1b".repeat(12)}`, `eyJabcdefgh.${"A1b".repeat(12)}.${"A1b".repeat(12)}`,
    `postgres://app:${"A1b".repeat(12)}@db.example.test/x`,
    `password=${"A1b".repeat(12)}`, `api_key=${"A1b".repeat(12)}`,
    `Bearer ${"A1b".repeat(12)}`, `Authorization: Basic ${"A1b".repeat(12)}`,
    `-----BEGIN PRIVATE KEY-----\n${"A1b+".repeat(12)}`,
  ];
  const cases: Array<[Record<string, unknown>, string, ReadonlySet<string>]> = [
    ...oldRuleFixtures.flatMap(secret => [
      [{ [secret]: "value", keep: "ordinary" }, secret, new Set([session])],
      [{ output: secret, keep: "ordinary" }, secret, new Set([session])],
    ] as Array<[Record<string, unknown>, string, ReadonlySet<string>]>),
    ...(["connect_id", "room", "api-key", "x-api-key", "X-Amz-Signature", "X-Amz-Security-Token",
      "pass", "passphrase", "credential", "credentials", "private_key"] as const)
      .map(key => [{ [key]: key === "connect_id" || key === "room" ? uuid : token, keep: "ordinary" },
        key === "connect_id" || key === "room" ? uuid : token, new Set()] as [Record<string, unknown>, string, ReadonlySet<string>]),
    ...[
      { name: "Authorization", value: token, keep: "ordinary" },
      { key: "DB_PASSWORD", value: token, keep: "ordinary" },
      { header: "Cookie", value: token, keep: "ordinary" },
      { pair: ["Cookie", token], keep: "ordinary" },
      { rawHeaders: ["Cookie", token, "User-Agent", "ordinary"], keep: "ordinary" },
    ].map(value => [value, token, new Set()] as [Record<string, unknown>, string, ReadonlySet<string>]),
  ];
  for (const [container, secret, foreignIds] of cases) {
    let encoded = JSON.stringify(container);
    for (let layers = 0; layers <= 6; layers++) {
      const output = redactShareText(encoded, foreignIds);
      assert.ok(!output.includes(secret), `leaked ${secret.slice(0, 18)} through ${layers} layers`);
      let parsed: unknown = JSON.parse(output);
      for (let i = 0; i < layers; i++) parsed = JSON.parse(parsed as string);
      if (!secret.includes("BEGIN PRIVATE KEY")) {
        assert.equal((parsed as Record<string, unknown>).keep, "ordinary", JSON.stringify(container));
      }
      encoded = JSON.stringify(encoded);
    }
  }
  const collisions = JSON.parse(redactShareText(JSON.stringify({ [token]: 1, [otherToken]: 2 })));
  assert.equal(collisions["[credential]"], 1);
  assert.equal(collisions["[credential] (2)"], 2);
  const named = JSON.parse(redactShareText(JSON.stringify({ key: "DB_PASSWORD", value: token })));
  assert.equal(named.key, "[credential]");
  assert.equal(named.value, "[credential]");
  assert.ok(!redactShareText(JSON.stringify({ passphrase: { output: token } })).includes(token));
  for (const safe of [
    { token: null, Cookie: "", keep: "ordinary" },
    { passphrase: { type: "string" }, keep: "ordinary" },
  ]) assert.equal(redactShareText(JSON.stringify(safe)), JSON.stringify(safe));
});

test("forty thousand colliding JSON keys retain every value with bounded CPU", () => {
  const original = Object.fromEntries(Array.from({ length: 40_000 }, (_, index) => [`/Users/u${index}`, index]));
  const input = JSON.stringify(original);
  const start = process.cpuUsage();
  const output = redactShareText(input);
  const used = process.cpuUsage(start);
  assert.ok((used.user + used.system) / 1000 < SLOW_RUNNER_CPU_MS, "key suffixing must be linear");
  const projected = JSON.parse(output) as Record<string, number>;
  assert.equal(Object.keys(projected).length, 40_000);
  for (let index = 0; index < 40_000; index++) {
    assert.equal(projected[index === 0 ? "~" : `~ (${index + 1})`], index);
  }
});

test("case-insensitive header pairs hide every value-like field through JSON layers", () => {
  const secret = "A1b".repeat(20);
  const cases = [
    { Name: "Cookie", Value: `sid=${secret}`, keep: "ordinary" },
    { Key: "DB_PASSWORD", VAL: secret, keep: "ordinary" },
    { Header: "Authorization", value: `Bearer ${secret}`, keep: "ordinary" },
    { headerName: "Cookie", headerValue: `sid=${secret}`, keep: "ordinary" },
    { field: "DB_PASSWORD", val: secret, keep: "ordinary" },
    { name: "User-Agent", HEADER: "Cookie", Value: secret, val: secret, HeaderValue: secret, keep: "ordinary" },
  ];
  for (const container of cases) {
    let encoded = JSON.stringify(container);
    for (let layers = 0; layers <= 6; layers++) {
      const output = redactShareText(encoded);
      assert.ok(!output.includes(secret), `named value leaked through ${layers} layers`);
      let parsed: unknown = JSON.parse(output);
      for (let i = 0; i < layers; i++) parsed = JSON.parse(parsed as string);
      assert.equal((parsed as Record<string, unknown>).keep, "ordinary");
      encoded = JSON.stringify(encoded);
    }
  }
  const empty = JSON.stringify({ Name: "Cookie", Value: null, val: "", keep: "ordinary" });
  assert.equal(redactShareText(empty), empty);
});

test("foreign ID matching is reused for a large JSON value and transcript page", () => {
  const ids = new Set(Array.from({ length: 1_000 }, (_, index) => `private-id-${String(index).padStart(4, "0")}`));
  const privateId = "private-id-0999";
  const leaves = Array(50_000).fill("ordinary");
  leaves[25_000] = privateId;
  const start = process.cpuUsage();
  const output = redactShareText(JSON.stringify(leaves), ids);
  const used = process.cpuUsage(start);
  assert.ok((used.user + used.system) / 1000 < SLOW_RUNNER_CPU_MS, "50,000 leaves should share one ID matcher");
  assert.ok(!output.includes(privateId));
  const pageStart = process.cpuUsage();
  const events = Array.from({ length: 100 }, (_, index) => projectShareEvent({
    eventId: `event-${index}`, ts: "2026-12-16T00:00:00Z", sessionId: own.sessionId,
    source: own.source, actorName: "Person", toolName: "tool", content: index === 50 ? privateId : "ordinary",
  }, own, ids));
  const pageUsed = process.cpuUsage(pageStart);
  assert.ok((pageUsed.user + pageUsed.system) / 1000 < SLOW_RUNNER_CPU_MS, "a 100-event page should reuse ID matching per event");
  assert.equal(events.length, 100);
  assert.ok(!JSON.stringify(events).includes(privateId));
});

test("JSON embedded in prose and JSON lines is projected without losing surrounding text", () => {
  const secret = "A1b".repeat(10);
  const embedded = `log [{"Name":"Cookie","Value":"sid=${secret}"}] end`;
  const embeddedOutput = redactShareText(embedded);
  assert.ok(!embeddedOutput.includes(secret));
  assert.ok(embeddedOutput.startsWith("log ["));
  assert.ok(embeddedOutput.endsWith("] end"));
  const result = `Result: {"Cookie":"sid=${secret}","keep":"ordinary"} tail`;
  const resultOutput = redactShareText(result);
  assert.ok(!resultOutput.includes(secret));
  assert.ok(resultOutput.includes('"keep":"ordinary"'));
  assert.ok(resultOutput.endsWith(" tail"));
  const lines = Array.from({ length: 100 }, (_, index) =>
    JSON.stringify({ Cookie: `sid=${secret}`, keep: `line-${index}` })).join("\n");
  const linesOutput = redactShareText(lines);
  assert.ok(!linesOutput.includes(secret));
  assert.equal(linesOutput.split("\n").length, 100);
  assert.ok(linesOutput.includes('"keep":"line-99"'));
  for (const plain of ["{b} [c]", 'if (a) { b["token"] }']) {
    assert.equal(redactShareText(plain), plain);
  }
  assert.ok(!redactShareText(`Result: {"Cookie":"sid=${secret}`).includes(secret));
  for (const pattern of ["{", "[", "}{", "[{"]) {
    const hostile = pattern.repeat(Math.ceil(4 * 1024 * 1024 / pattern.length)).slice(0, 4 * 1024 * 1024);
    const start = process.cpuUsage();
    assert.equal(redactShareText(hostile), hostile);
    const used = process.cpuUsage(start);
    assert.ok((used.user + used.system) / 1000 < SLOW_RUNNER_CPU_MS, `unbalanced ${JSON.stringify(pattern)} must stay bounded`);
  }
  const repeated = '{"a":1} '.repeat(Math.ceil(4 * 1024 * 1024 / 8)).slice(0, 4 * 1024 * 1024);
  const start = process.cpuUsage();
  redactShareText(repeated);
  const used = process.cpuUsage(start);
  assert.ok((used.user + used.system) / 1000 < SLOW_RUNNER_CPU_MS, "repeated JSON snippets must stay bounded");
});

test("brackets in terminal output remain ordinary text", () => {
  const lines = Array.from({ length: 300 }, (_, index) =>
    `\x1b[32mPASS ${index}\x1b[0m range [1, 2) grep '\\['`).join("\n");
  assert.equal(redactShareText(lines), lines);
  const brackets = Array.from({ length: 100 }, () => "range [1, 2) grep '\\['").join("\n");
  assert.equal(redactShareText(brackets), brackets);
});

test("credential labels own embedded JSON and cut-off name/value pairs", () => {
  const secret = "aB3".repeat(10);
  for (const value of [
    `Cookie: {"a":"${secret}"} tail`,
    `Authorization: token ["${secret}"] tail`,
    `--token ["${secret}"] tail`,
    `TOKEN=["${secret}"] tail`,
    `password: {"v":"${secret}"} tail`,
    `{"Name":"Cookie","Value":"${secret}`,
    `[{"a":1},{"name":"Cookie","value":"${secret}`,
    `[[[[[ x [{"Name":"Cookie","Value":"${secret}"}] ]]]]] tail`,
    `{ "un [{"Name":"Cookie","Value":"${secret}"}] tail`,
    `\\"Value\\":\\"${secret}\\",\\"Name\\":\\"Cookie\\"`,
  ]) assert.ok(!redactShareText(value).includes(secret), value);
});

test("cut-off pair values close only at their matching quote escape depth", () => {
  const secret = "aB3".repeat(10);
  for (const depth of [0, 1, 3]) {
    const quote = `${"\\".repeat(depth)}"`;
    const innerQuote = `${"\\".repeat(depth + 1)}"`;
    const fields = `${quote}name${quote}:${quote}Authorization${quote}`;
    const neighbour = `${quote}keep${quote}:${quote}ordinary${quote}`;
    for (const value of [
      `a${innerQuote}b${secret}`,
      `a${secret}${innerQuote}b`,
      `a${secret}${innerQuote}`,
    ]) {
      const input = `{${quote}value${quote}:${quote}${value}${quote},${fields},${neighbour}`;
      const output = redactShareText(input);
      assert.ok(!output.includes(secret), `escape depth ${depth}: ${input}`);
      assert.ok(output.includes(neighbour), `ordinary neighbour survives at escape depth ${depth}`);
    }
  }
});

test("schema keys before JSON and in cut-off pairs remain ordinary text", () => {
  for (const plain of [
    'schema primary_key: {"column":"id","table":"users"} tail',
    'primary key: ["id"]',
    'the key: [1, 2] is fine',
    ...["primary_key", "foreign_key", "public_key", "sort_key", "partition_key",
      "composite_key", "unique_key", "max_token", "max_tokens"].map(key =>
      `${key}: {"column":"id"} tail`),
    '{"name":"primary_key","value":"id"',
    '{"value":"id","name":"foreign_key"',
  ]) assert.equal(redactShareText(plain), plain);
  const secret = "aB3".repeat(10);
  assert.ok(!redactShareText(`primary_key: {"token":"${secret}"}`).includes(secret));
  assert.ok(!redactShareText(`api_key: ["${secret}"]`).includes(secret));
  assert.ok(!redactShareText(`{"name":"api_key","value":"${secret}`).includes(secret));
});

test("embedded text redacts identically through JSON string wrappers", () => {
  const secret = "aB3".repeat(10);
  const cases: Array<{ text: string; secret?: string }> = [
    { text: `Result: {"Cookie":"sid=${secret}","keep":"ordinary"} tail`, secret },
    { text: `log [{"Name":"Cookie","Value":"${secret}"}] end`, secret },
    { text: `Cookie: {"a":"${secret}"} tail`, secret },
    { text: `Authorization: token ["${secret}"] tail`, secret },
    { text: `--token ["${secret}"] tail`, secret },
    { text: `TOKEN=["${secret}"] tail`, secret },
    { text: `password: {"v":"${secret}"} tail`, secret },
    { text: `{"Name":"Cookie","Value":"${secret}`, secret },
    { text: `{"value":"${secret}","name":"Authorization"`, secret },
    { text: `\x1b[32mPASS\x1b[0m range [1, 2) grep '\\['` },
    { text: "src/connect/store.ts" },
    { text: "mcp__github__create_issue" },
    { text: 'schema primary_key: {"column":"id","table":"users"} tail' },
    { text: 'primary key: ["id"]' },
    { text: 'the key: [1, 2] is fine' },
    { text: '{"name":"primary_key","value":"id"' },
    { text: `primary_key: {"token":"${secret}"}`, secret },
    { text: `api_key: ["${secret}"]`, secret },
    { text: `password=${secret}`, secret },
    { text: `Bearer ${secret}`, secret },
    { text: `https://example.test/cloud/shared/${secret}`, secret },
  ];
  const wrappers: Array<{ name: string; wrap: (value: string) => string; unwrap: (value: string) => string }> = [
    { name: "JSON string", wrap: JSON.stringify, unwrap: value => JSON.parse(value) as string },
    { name: "output", wrap: value => JSON.stringify({ output: value }),
      unwrap: value => (JSON.parse(value) as { output: string }).output },
    { name: "content", wrap: value => JSON.stringify([{ content: [{ text: value }] }]),
      unwrap: value => (JSON.parse(value) as Array<{ content: Array<{ text: string }> }>)[0]!.content[0]!.text },
    { name: "double encoded", wrap: value => JSON.stringify(JSON.stringify(value)),
      unwrap: value => JSON.parse(JSON.parse(value) as string) as string },
  ];
  for (const entry of cases) {
    const expected = redactShareText(entry.text);
    if (entry.secret) assert.ok(!expected.includes(entry.secret), entry.text);
    for (const wrapper of wrappers) {
      const output = redactShareText(wrapper.wrap(entry.text));
      assert.equal(wrapper.unwrap(output), expected, `${wrapper.name}: ${entry.text}`);
    }
  }
});

test("embedded JSON in many leaves and large leaves stays bounded", () => {
  const many = JSON.stringify(Array.from({ length: 50_000 }, () => '{"a":1} x'));
  let start = process.cpuUsage();
  JSON.parse(redactShareText(many));
  let used = process.cpuUsage(start);
  assert.ok((used.user + used.system) / 1000 < SLOW_RUNNER_CPU_MS, "many embedded JSON leaves must stay bounded");
  for (const part of ["[", '{"a":1} ']) {
    const leaf = part.repeat(Math.ceil(4 * 1024 * 1024 / part.length)).slice(0, 4 * 1024 * 1024);
    start = process.cpuUsage();
    const output = redactShareText(JSON.stringify({ output: leaf }));
    used = process.cpuUsage(start);
    const projected = (JSON.parse(output) as { output: string }).output;
    if (part === "[") assert.equal(projected, leaf);
    else assert.ok(projected.length > 0);
    assert.ok((used.user + used.system) / 1000 < SLOW_RUNNER_CPU_MS, `large ${part} leaf must stay bounded`);
  }
});

test("nested share text hides structured secrets at depth and value limits", () => {
  for (const length of [12, 5_000]) {
    const secret = "aB3".repeat(Math.ceil(length / 3)).slice(0, length);
    const forms = [
      `token=${secret}`,
      JSON.stringify(["--token", secret]),
      `-u bob:${secret}`,
      JSON.stringify({ token: { value: secret } }),
      `Cookie: sid=${secret}`,
      JSON.stringify({ "Set-Cookie": [`sid=${secret}`] }),
      `Authorization: token ${secret}`,
    ];
    for (const form of forms) {
      let wrapped = form;
      for (let depth = 0; depth <= 12; depth++) {
        const output = redactShareText(wrapped);
        assert.ok(!output.includes(secret), `leak at depth ${depth} for ${form.slice(0, 36)}`);
        if (depth > 0 || /^[\[{]/.test(form)) assert.doesNotThrow(() => JSON.parse(output));
        wrapped = depth % 2 === 0 ? JSON.stringify(wrapped) : JSON.stringify({ w: wrapped });
      }
    }
  }
  const secret = "aB3".repeat(10);
  const overBudget = JSON.stringify([...Array.from({ length: 50_000 }, () => "ordinary"),
    `Result: {"token":"${secret}"} tail`]);
  const result = redactShareText(overBudget);
  assert.ok(!result.includes(secret));
  assert.ok(result.includes("[content hidden]"));
  const manyRanges = '{"a":1} '.repeat(50_000) + `Result: {"value":"${secret}"} tail`;
  const projectedRanges = redactShareText(manyRanges);
  assert.ok(!projectedRanges.includes(secret));
  assert.ok(projectedRanges.endsWith(" tail"));
});

test("duplicate JSON fields and bracketed credentials never expose earlier values", () => {
  const password = "hunter2SecretXY";
  for (const raw of [
    `{"password":"${password}","password":null}`,
    `{"a":{"password":"${password}"},"a":1}`,
    `{"\\u0070assword":"${password}","password":null}`,
  ]) assert.equal(redactShareText(raw), "[content hidden]");
  const embedded = `log {"password":"${password}","password":null} tail`;
  assert.equal(redactShareText(embedded), "log [content hidden] tail");
  for (const raw of [
    `password="abc{}${password}"`,
    `password='abc[1]${password}'`,
    `Cookie: prefs={"theme":"darkSecretVal"}; sid=${password}`,
    `Authorization: token ["${password}"]; more=${password}`,
  ]) {
    const output = redactShareText(raw);
    assert.ok(!output.includes(password), raw);
    assert.ok(!output.includes("darkSecretVal"), raw);
  }
});

test("shared JSON keeps ordinary pairs and numeric Docker users", () => {
  for (const ordinary of [
    '["monkey","giraffe"]',
    '["docker","run","-u","1000:1000"]',
    '["docker","exec","web","-u","1000:1000"]',
  ]) assert.equal(redactShareText(ordinary), ordinary);
  const secret = "hunter2SecretXY";
  for (const raw of [
    `["Cookie","sid=${secret}"]`,
    `["GITHUB_TOKEN","${secret}"]`,
    `["Host","x","API_KEY","${secret}"]`,
    `["Host","x","access_token","${secret}"]`,
    `["Host","x","Authorization","${secret}","A","b"]`,
    `["curl","-u","bob:${secret}"]`,
  ]) assert.ok(!redactShareText(raw).includes(secret));
});

test("credential-named JSON fields hide dotted values", () => {
  for (const key of ["apiKey", "password"]) {
    const output = JSON.parse(redactShareText(JSON.stringify({ [key]: "Some.DottedName", keep: "ordinary" }))) as Record<string, string>;
    assert.ok(!JSON.stringify(output).includes("Some.DottedName"));
    assert.equal(output.keep, "ordinary");
  }
  for (const literal of ["string", "boolean", "z.string()", "process.env.X", "os.environ.X"]) {
    const raw = JSON.stringify({ apiKey: literal });
    assert.equal(redactShareText(raw), raw);
  }
});

test("hostile public keys and deep transcript fields fail closed", () => {
  assert.doesNotThrow(() => redactShareText('{"public_key":{"toString":"x"}}'));
  assert.equal(JSON.parse(redactShareText('{"public_key":{"toString":"x"}}')).public_key, "[credential]");
  const deep = `{"public_key":${"[".repeat(6_000)}0${"]".repeat(6_000)}}`;
  assert.doesNotThrow(() => redactShareText(deep));
  const event = { eventId: "event-1", ts: "2026-12-16T00:00:00Z", sessionId: own.sessionId,
    source: own.source, content: deep, toolName: '{"public_key":{"toString":"x"}}' };
  const projected = projectShareEvent(event, own, new Set());
  assert.ok(projected);
  assert.ok(!JSON.stringify(projected).includes('"toString":"x"'));
});

test("credential values stay hidden across headers, assignments, arrays and wrappers", () => {
  const secret = "hunter2TAILzz9";
  const values = [secret, `a{}${secret}`, `a{"b":1}${secret}`, `[1]${secret}`, `}{${secret}`,
    `a]${secret}[`, `{"t":"${secret}"}`, `a,${secret}`, `x {"a":[1]} ${secret}`];
  const contexts: Array<(value: string) => string> = [
    value => `password="${value.replace(/"/g, '\\"')}" end`,
    value => `password='${value}' end`,
    value => `Cookie: a=1; p=${value}; z=${secret}`,
    value => `Set-Cookie: p=${value}; Path=/`,
    value => `Authorization: Bearer ${value}`,
    value => `curl -H 'Cookie: p=${value}' https://x.y`,
    value => `curl -H "Authorization: Bearer ${value.replace(/"/g, '\\"')}" u`,
    value => JSON.stringify({ password: value }),
    value => JSON.stringify({ headers: [{ name: "Cookie", value }] }),
    value => JSON.stringify({ headers: ["Cookie", value] }),
    value => JSON.stringify({ headers: ["Accept", "x", "Cookie", value] }),
    value => JSON.stringify({ rawHeaders: ["Host", "x", "Authorization", value, "A", "b"] }),
    value => JSON.stringify({ argv: ["cli", "--token", value, "x"] }),
    value => JSON.stringify({ argv: ["curl", "-u", value, "x"] }),
    value => `{"password":${JSON.stringify(value)},"password":null}`,
    value => `{"a":{"password":${JSON.stringify(value)}},"a":1}`,
    value => `{"p\\u0061ssword":${JSON.stringify(value)},"password":null}`,
    value => `export API_TOKEN="${value.replace(/"/g, '\\"')}"`,
    value => `cli --password "${value.replace(/"/g, '\\"')}" run`,
    value => `cli --user '${value}' run`,
    value => `curl -u "${value.replace(/"/g, '\\"')}" run`,
  ];
  const wrappers: Array<(value: string) => string> = [
    value => value,
    value => JSON.stringify({ output: value }),
    value => `log ${JSON.stringify({ o: value })} z`,
    value => `a\n${value}\nb`,
  ];
  let count = 0;
  contexts.forEach((context, contextIndex) => values.forEach((value, valueIndex) =>
    wrappers.forEach((wrap, wrapperIndex) => {
      const output = redactShareText(wrap(context(value)));
      assert.ok(!output.includes(secret), `case ${contextIndex}/${valueIndex}/${wrapperIndex}`);
      count++;
    })));
  assert.equal(count, 756);
  for (const ordinary of [
    '{"animals":["monkey","giraffe","elephant"]}',
    '{"argv":["docker","exec","-u","1000:1000","x"]}',
    'plain {"a":1} text',
    '{"rows":[["id","key","value"],["1","ab","cd"]]}',
  ]) assert.equal(redactShareText(ordinary), ordinary);
  assert.equal(redactShareText('{"a":1,"a":2}'), "[content hidden]");
  for (const part of ["[", '{"a":1} ', '{"', 'password="{', 'Cookie: {', '{"a":1,"a":2} ', '"\\']) {
    const input = part.repeat(Math.floor(4 * 1024 * 1024 / part.length));
    const start = process.cpuUsage();
    redactShareText(input);
    const used = process.cpuUsage(start);
    assert.ok((used.user + used.system) / 1000 < SLOW_RUNNER_CPU_MS, `${part} must remain bounded`);
  }
});

test("share scrubber removes each credential through transcript wrappers", () => {
  const synthetic = "aB3".repeat(12);
  const pem = `-----BEGIN PRIVATE KEY-----\n${"Ab3+".repeat(12)}`;
  const secrets = [
    ...SHARE_REDACT_TOKEN_PREFIXES.map(prefix => `${prefix}${synthetic}`),
    ...["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "sk-", "sk_live_",
      "rk_live_", "sk_test_", "rk_test_", "xoxb-", "glpat-", "npm_", "hf_", "whsec_"].map(prefix => `${prefix}${synthetic}`),
    `AKIA${"A1B2".repeat(4)}`, `ASIA${"A1B2".repeat(4)}`, `AIza${synthetic}`,
    `eyJabcdefgh.${synthetic}.${synthetic}`, pem,
    `postgres://app:${synthetic}@db.example.test/x`,
    `password=${synthetic}`, `api_key=${synthetic}`,
    `Bearer ${synthetic}`, `Authorization: Basic ${synthetic}`,
  ];
  const wrappers: Array<[string, (secret: string) => string]> = [
    ["bare", secret => secret],
    ["label", secret => `Error: ${secret}`],
    ["assignment", secret => `--env=${secret}`],
    ["JSON", secret => JSON.stringify({ output: secret })],
    ["nested JSON", secret => JSON.stringify({ output: JSON.stringify({ command: secret }) })],
    ["escaped newline", secret => `\\n${secret}`],
    ["real newline", secret => `\n${secret}`],
    ["colour", secret => `\x1b[32m${secret}\x1b[0m`],
    ["quoted", secret => `"${secret}"`],
    ["URL path", secret => `https://example.test/path/${secret}`],
    ["punctuation", secret => `${secret}. , ; )`],
    ["line number", secret => `42: ${secret}`],
  ];
  for (const secret of secrets) {
    for (const [wrapper, surround] of wrappers) {
      const text = surround(secret);
      assert.ok(!redactShareText(text).includes(secret), `${wrapper} leaked ${secret.slice(0, 20)}`);
    }
  }
  const assignments: Array<[string, string]> = [
    ["token=abcdefghijklmnop", "abcdefghijklmnop"],
    ["secret=abcdefghijklmnop", "abcdefghijklmnop"],
    ["token = abcdefghijklmnop", "abcdefghijklmnop"],
    ["secret = abcdefghijklmnop", "abcdefghijklmnop"],
    ["token = Ab3dEf6hIj9kLm2nOp5q", "Ab3dEf6hIj9kLm2nOp5q"],
    ["token: Ab3dEf6hIj9kLm2nOp5q", "Ab3dEf6hIj9kLm2nOp5q"],
    ["secret = wJalrXUtnFEMIK7MDENGbPxRfiCY", "wJalrXUtnFEMIK7MDENGbPxRfiCY"],
    ["secret: wJalrXUtnFEMIK7MDENGbPxRfiCY", "wJalrXUtnFEMIK7MDENGbPxRfiCY"],
    ["token = abc123_def456ghi789", "abc123_def456ghi789"],
    ["token: abc123_def456ghi789", "abc123_def456ghi789"],
    [`password=hunter2(Zq9!xyzzy`, "Zq9"],
    [`"password":"hunter2(Zq9xyzzy"`, "Zq9"],
    [`"password":"{Zq9xyzzy"`, "Zq9"],
    [String.raw`password=abc\Zq9xyzzy`, "Zq9"],
    [`"password":"correct horse battery"`, "horse battery"],
    [`Error: password=${synthetic}`, synthetic], [`note: secret=${synthetic}`, synthetic],
    [`env: DB_PASSWORD=${synthetic}`, synthetic], [`{"output":"password=${synthetic}"}`, synthetic],
    [`{"command":"GITHUB_TOKEN=${synthetic} gh pr list"}`, synthetic],
    [`Cookie: session=${synthetic}; path=/`, synthetic], [`Set-Cookie: id=${synthetic}`, synthetic],
    [`--token ${synthetic}`, synthetic], [`--api-key ${synthetic}`, synthetic],
    [`--user alice:${synthetic}`, synthetic], [`DB_PASS=${synthetic}`, synthetic],
    [`Authorization: token ${synthetic}`, synthetic],
    ...["API_KEY", "api_key", "access_token", "STRIPE_KEY", "SLACK_TOKEN", "ADMIN_TOKEN", "ENCRYPTION_KEY"]
      .map(key => [`${key}=${synthetic}`, synthetic] as [string, string]),
    [`ENCRYPTION_KEY=${"a".repeat(24)}`, "a".repeat(24)],
  ];
  for (const [text, secret] of assignments) assert.ok(!redactShareText(text).includes(secret), text);
  for (const boundary of [String.raw`\u001b[32m`, String.raw`\x1b[32m`, "ESC[K", "%3D", "%0A"]) {
    const token = `sh_at_${synthetic}`;
    assert.ok(!redactShareText(`${boundary}${token}`).includes(token), boundary);
  }
  for (const key of [
    `-----BEGIN PRIVATE KEY-----\n> ${"Ab3+".repeat(12)}`,
    `-----BEGIN PRIVATE KEY-----\n42\t${"Ab3+".repeat(12)}`,
    `-----BEGIN PRIVATE KEY----- "${"Ab3+".repeat(12)}"`,
  ]) assert.ok(!redactShareText(key).includes("Ab3+".repeat(12)), "PEM material leaked");

  // These are ordinary code or documentation, even though they mention credentials.
  const knownExceptions = [
    "password: string", "password: z.string()", "Reset password: click",
    "token = getAccessToken()", "token = someIdentifier", "secret = get_access_token",
    "token = $accessToken", "secret = config.accessToken", "primary_key: id", "foreign_key: user_id",
    "max_token: 4096", "docs?token=", "docker run -u 1000:1000", "the basic authentication flow",
    "risk-management-configuration-file",
  ];
  for (const text of knownExceptions) assert.equal(redactShareText(text), text);
});

test("share scrubber preserves ordinary identifiers and tracks issued token prefixes", () => {
  for (const plain of [
    "mcp__github__create_issue", "mcp__claude_ai_Gmail__authenticate", "configuration.something.otherThings",
    "document.documentElement.scrollHeight", "sh_run_integration_tests", "rc_load_configuration",
    "agent-relay-desktop.installer.manifest", "const token: string", "const secret: value",
  ]) assert.equal(redactShareText(plain), plain);

  const sourceRoot = fileURLToPath(new URL("../src/", import.meta.url));
  const issued = new Set<string>();
  const visit = (directory: string): void => {
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      const path = join(directory, entry.name);
      if (entry.isDirectory()) { visit(path); continue; }
      if (!entry.name.endsWith(".ts")) continue;
      const source = readFileSync(path, "utf8");
      for (const match of source.matchAll(/(?:opaqueToken\(|[A-Z_]*(?:TOKEN|CREDENTIAL|KEY)_PREFIX\s*=)\s*["']((?:sh|rth|cld|mcp|rc)_[a-z_]+_)["']/g)) {
        issued.add(match[1]!);
      }
      for (const match of source.matchAll(/\b((?:at|nt|fk|wh)_live_)/g)) issued.add(match[1]!);
    }
  };
  visit(sourceRoot);
  for (const prefix of ["at_live_", "nt_live_", "fk_live_", "wh_live_"]) {
    assert.ok(SHARE_REDACT_TOKEN_PREFIXES.some(known => known === prefix), `live token family needs a share scrub rule: ${prefix}`);
  }
  for (const prefix of issued) {
    if (prefix === "sh_run_") continue; // Public run IDs are not credentials.
    assert.ok(SHARE_REDACT_TOKEN_PREFIXES.some(known => prefix.startsWith(known)), `new issued prefix needs a share scrub rule: ${prefix}`);
  }
  for (const prefix of SHARE_REDACT_TOKEN_PREFIXES) {
    assert.equal(redactShareText(`${prefix}${"A".repeat(32)}`), "[credential]", prefix);
  }
});

test("foreign identifier replacement scales with text and identifier count", () => {
  assert.equal(redactShareText("abcde", new Set(["bc", "abcde"])), "[other session]");
  const ids = new Set(Array.from({ length: 128 }, (_, index) => `child-session-${index.toString().padStart(4, "0")}`));
  const text = "ordinary transcript words and child-session-0127. ".repeat(100_000).slice(0, 4 * 1024 * 1024);
  const cpuMs = (input: string): number => {
    const start = process.cpuUsage();
    redactShareText(input, ids);
    const used = process.cpuUsage(start);
    return (used.user + used.system) / 1000;
  };
  redactShareText(text, ids);
  const half = text.slice(0, text.length / 2);
  const halfMs = Math.min(...Array.from({ length: 3 }, () => cpuMs(half)));
  const fullMs = Math.min(...Array.from({ length: 3 }, () => cpuMs(text)));
  const redacted = redactShareText(text, ids);
  assert.ok(!redacted.includes("child-session-0127"));
  assert.ok(fullMs < Math.max(halfMs * 5, 100), `foreign-ID growth must stay bounded (${halfMs.toFixed(1)} to ${fullMs.toFixed(1)} ms)`);
});

test("foreign analysis evidence makes the result unavailable without revealing a child session", () => {
  const raw = {
    schemaVersion: 1, analysisVersion: "v1", sourceFingerprint: "fingerprint", durationMs: 2,
    analysis: {
      sessionId: own.sessionId, source: own.source, title: "Parent with child-session-secret",
      evidence: { relatedSessionIds: [child], references: [
        { id: "r1", sessionId: own.sessionId, summary: "root" },
        { id: "c1", sessionId: child, summary: "private child detail" },
      ] },
      understanding: { claims: [{ text: "Child did private work", evidenceIds: ["c1"] }] },
    },
  };
  const projected = projectShareAnalysis(raw, own);
  assert.deepEqual(projected, { status: "unavailable" });
  assert.ok(!JSON.stringify(projected).includes(child));
});

test("transcript projection keeps only rendered fields and redacts credentials, IDs, paths and remotes", () => {
  const event = {
    eventId: "event-1", ts: "2026-12-16T00:00:00Z", sessionId: own.sessionId, source: own.source,
    type: "tool_call", toolName: "Bash", toolStatus: "ok", actorName: "ctl:private-user", machineId: "machine-private",
    userId: "user-private", projectId: "project-private", nativeResumeId: "resume-private",
    parentSessionId: child, childSessionIds: ["another-child"],
    repositoryRemote: "https://alice:secret@example.test/repo.git",
    content: "machine-private user-private project-private resume-private child-session-secret another-child /Users/alice/private/project ghp_123456789012345678901234 https://alice:secret@example.test/repo.git",
    toolCalls: [{ args: { token: "private-arg" } }], metadata: { child: "private-detail" },
  };
  const forbidden = foreignSessionIds(event, own.sessionId);
  const projected = projectShareEvent(event, own, forbidden);
  assert.ok(projected);
  assert.deepEqual(Object.keys(projected).sort(), ["eventId", "ts", "source", "type", "toolName", "toolStatus", "actorName", "content"].sort());
  assert.equal(projected.actorName, "Person");
  const serialized = JSON.stringify(projected);
  for (const secret of [child, "another-child", "machine-private", "user-private", "project-private", "resume-private", "/Users/alice", "ghp_123456789012345678901234", "alice:secret", "private-arg", "private-detail"]) {
    assert.ok(!serialized.includes(secret), secret);
  }
  assert.ok(serialized.includes("~/private/project"));
  assert.equal(redactShareText("project/src/file.ts 00000000-0000-4000-8000-000000000001"),
    "project/src/file.ts 00000000-0000-4000-8000-000000000001");
  assert.equal(redactShareText("ssh://secret-token@example.test/repo.git"), "[credential-bearing remote]");
  assert.equal(projectShareEvent({ ...event, sessionId: child }, own, forbidden), null);
});

test("summaries are root-session text but their output is still untrusted", () => {
  const forbidden = new Set([child]);
  const summary = projectShareSummary({ status: "ready", summary: `Worked with ${child} and sk-12345678901234567890`, model: "model", builtAt: "2026-12-16T00:00:00Z" }, forbidden);
  assert.equal(summary.status, "ready");
  assert.ok(!JSON.stringify(summary).includes(child));
  assert.ok(!JSON.stringify(summary).includes("sk-12345678901234567890"));
  assert.equal(redactShareText("Bearer abcdefghijklmnop"), "Bearer [credential]");
  assert.deepEqual(projectShareSummary({ status: "ready", summary: "cross-session", model: "model",
    builtAt: "2026-12-16T00:00:00Z", relatedSessionIds: [child] }, forbidden, own.sessionId), { status: "unavailable" });
});

test("ready analysis is a closed one-session projection matching the contract", () => {
  const document = YAML.parse(readFileSync(new URL("../openapi.yaml", import.meta.url), "utf8"));
  const schema = document.components.schemas.SessionShareAnalysisResult;
  const tree = (node: any): unknown => {
    if (node?.properties) return Object.fromEntries(Object.entries(node.properties).map(([key, child]) => [key, tree(child)]));
    if (node?.items) return [tree(node.items)];
    if (node?.anyOf) { const object = node.anyOf.find((entry: any) => entry.properties); if (object) return tree(object); }
    return true;
  };
  assert.deepEqual(SHARE_ANALYSIS_ALLOWLIST, tree(schema), "runtime allow-list must track the closed contract");
  const fixture = (node: any): any => {
    if (node.const !== undefined) return node.const;
    if (node.enum) return node.enum[0];
    if (node.anyOf) return fixture(node.anyOf.find((entry: any) => entry.type !== "null") ?? node.anyOf[0]);
    if (node.type === "object") return Object.fromEntries((node.required ?? []).map((key: string) => [key, fixture(node.properties[key])]));
    if (node.type === "array") return [];
    if (Array.isArray(node.type)) return fixture({ ...node, type: node.type.find((value: string) => value !== "null") });
    if (node.type === "number" || node.type === "integer") return 0;
    if (node.type === "boolean") return false;
    if (node.type === "string") return node.format === "date-time" ? "2026-12-16T00:00:00Z" : "x";
    throw Error(`Unknown schema node ${JSON.stringify(node)}`);
  };
  const raw = fixture(schema);
  raw.analysis.sessionId = own.sessionId;
  raw.analysis.source = own.source;
  raw.analysis.snapshotId = "machine-private";
  raw.analysis.evidence.relatedSessionIds = [];
  raw.analysis.metrics.filesChanged = [{ path: "/Users/alice/private/project/file.ts", editCount: 1, linesAdded: 1, linesRemoved: 0, userModified: false }];
  raw.analysis.evidence.references = [{ id: "r1", sessionId: own.sessionId, kind: "human-message", at: null,
    summary: "root", detail: null, truncated: false, isError: null, toolCallId: null }];
  const projected = projectShareAnalysis(raw, own);
  assert.equal(projected.status, "ready");
  if (projected.status !== "ready") return;
  const validate = new Ajv2020({ strict: false, validateFormats: false }).compile(schema);
  assert.ok(validate(projected.result), JSON.stringify(validate.errors));
  const serial = JSON.stringify(projected);
  assert.ok(!serial.includes("machine-private"));
  assert.ok(!serial.includes("/Users/alice"));
  assert.ok(!serial.includes("relatedSessionIds"));
  assert.ok(!serial.includes("sourceFingerprint"));
});
