import { isIP, type LookupFunction } from "node:net";
import { lookup } from "node:dns/promises";

// Public address policy from Cloud 247850045; evaluated over every DNS answer.
function ipv4Octets(address: string): number[] | null {
  const parts = address.split(".");
  if (parts.length !== 4) return null;
  const octets = parts.map((part) => (/^\d{1,3}$/.test(part) ? Number(part) : NaN));
  return octets.every((octet) => octet >= 0 && octet <= 255) ? octets : null;
}

// IANA IPv4 special-purpose registry entries that are not globally reachable,
// plus multicast and the reserved 240/4 block.
const BLOCKED_V4: ReadonlyArray<readonly [number, number, number, number, number]> = [
  [0, 0, 0, 0, 8], [10, 0, 0, 0, 8], [100, 64, 0, 0, 10], [127, 0, 0, 0, 8],
  [169, 254, 0, 0, 16], [172, 16, 0, 0, 12], [192, 0, 0, 0, 24], [192, 0, 2, 0, 24],
  [192, 88, 99, 0, 24], [192, 168, 0, 0, 16], [198, 18, 0, 0, 15], [198, 51, 100, 0, 24],
  [203, 0, 113, 0, 24], [224, 0, 0, 0, 4], [240, 0, 0, 0, 4],
];

function isPublicIpv4(octets: number[]): boolean {
  const value = ((octets[0]! << 24) >>> 0) + (octets[1]! << 16) + (octets[2]! << 8) + octets[3]!;
  return !BLOCKED_V4.some(([a, b, c, d, bits]) => {
    const base = ((a << 24) >>> 0) + (b << 16) + (c << 8) + d;
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    return ((value & mask) >>> 0) === ((base & mask) >>> 0);
  });
}

function ipv6Groups(address: string): number[] | null {
  let text = address.toLowerCase().split("%")[0]!;
  const lastColon = text.lastIndexOf(":");
  const dotted = text.slice(lastColon + 1);
  if (dotted.includes(".")) {
    // Rewrite a trailing dotted quad (::ffff:10.0.0.1) as two hex groups.
    const octets = ipv4Octets(dotted);
    if (!octets) return null;
    text = `${text.slice(0, lastColon + 1)}${((octets[0]! << 8) | octets[1]!).toString(16)}:${((octets[2]! << 8) | octets[3]!).toString(16)}`;
  }
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const parse = (part: string) => (part ? part.split(":").map((group) => (/^[0-9a-f]{1,4}$/.test(group) ? parseInt(group, 16) : NaN)) : []);
  const head = parse(halves[0] ?? "");
  const rest = halves.length === 2 ? parse(halves[1] ?? "") : [];
  const total = head.length + rest.length;
  if (halves.length === 1 ? total !== 8 : total > 7) return null;
  const groups = [...head, ...new Array(8 - total).fill(0), ...rest];
  return groups.every((group) => Number.isInteger(group)) ? groups : null;
}

function isPublicIpv6(groups: number[]): boolean {
  const g0 = groups[0]!;
  const g1 = groups[1]!;
  const embeddedV4 = [groups[6]! >> 8, groups[6]! & 0xff, groups[7]! >> 8, groups[7]! & 0xff];
  if (groups.slice(0, 7).every((group) => group === 0)) return false; // :: and ::1
  if (groups.slice(0, 5).every((group) => group === 0) && groups[5]! === 0xffff) return isPublicIpv4(embeddedV4); // ::ffff:a.b.c.d
  if (g0 === 0x64 && g1 === 0xff9b) return isPublicIpv4(embeddedV4); // NAT64
  if ((g0 & 0xfe00) === 0xfc00) return false; // unique local
  if ((g0 & 0xffc0) === 0xfe80) return false; // link local
  if ((g0 & 0xff00) === 0xff00) return false; // multicast
  if (g0 === 0x2001 && g1 === 0x0db8) return false; // documentation
  if (g0 === 0x2001 && g1 < 0x0200) return false; // Teredo, benchmarking, ORCHID and other IETF protocol assignments
  if (g0 === 0x2002) return false; // 6to4 can tunnel to private IPv4
  if (g0 === 0x0100 && groups.slice(1, 4).every((group) => group === 0)) return false; // discard-only
  return (g0 & 0xe000) === 0x2000; // global unicast is 2000::/3
}

export function isPublicIpAddress(address: string): boolean {
  const version = isIP(address.split("%")[0]!);
  if (version === 4) {
    const octets = ipv4Octets(address);
    return octets !== null && isPublicIpv4(octets);
  }
  if (version === 6) {
    const groups = ipv6Groups(address);
    return groups !== null && isPublicIpv6(groups);
  }
  return false;
}


// Node bypasses lookup for IP literals. Run this before every transport,
// independently of the configurable product hostname allowlist.
export function assertPublicCallbackUrl(value: string): URL {
  const url = new URL(value);
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (url.protocol !== "https:" || url.username || url.password || url.port
    || host === "localhost" || [".localhost", ".internal", ".local"].some(suffix => host.endsWith(suffix))
    || (isIP(host) !== 0 && !isPublicIpAddress(host))) {
    throw Object.assign(new Error("delivery.url must resolve to a public HTTPS address."), { code: "EPRIVATEADDRESS" });
  }
  return url;
}

// Kept separate from address validation so an approved deployment setting can
// supply a different host policy without changing the connection code.
export type CallbackHostPolicy = (hostname: string) => boolean;
export const chatGptCallbackHost: CallbackHostPolicy = hostname =>
  /(^|\.)(chatgpt|openai)\.com$/i.test(hostname);
export type CallbackResolver = (hostname: string) => Promise<Array<{ address: string; family: number }>>;
const resolveCallback: CallbackResolver = hostname => lookup(hostname, { all: true, verbatim: true });

export function validatingCallbackLookup(resolve: CallbackResolver = resolveCallback): LookupFunction {
  return (hostname, options, done) => {
    resolve(hostname).then(addresses => {
      // Fail closed for malformed/empty results and mixed public/private DNS.
      if (!addresses.length || !addresses.every(item => isPublicIpAddress(item.address))) {
        return done(Object.assign(new Error("Unavailable callback"), { code: "EPRIVATEADDRESS" }), "", 4);
      }
      const eligible = options.family === 4 || options.family === 6
        ? addresses.filter(item => item.family === options.family) : addresses;
      if (!eligible.length) return done(Object.assign(new Error("Unavailable callback"), { code: "ENODATA" }), "", 4);
      if (options.all) return done(null, eligible);
      done(null, eligible[0]!.address, eligible[0]!.family);
    }, error => done(error, "", 4));
  };
}
