import dns from "node:dns/promises";
import net from "node:net";

export type ProviderName = "antigravity" | "claude" | "codex";
export const PROVIDER_NAMES: readonly ProviderName[] = ["antigravity", "claude", "codex"];
export type NetworkMode = "offline" | "allow" | "online";

export interface NetworkPolicy {
  mode: NetworkMode;
  providers: readonly ProviderName[];
  tiloriHost?: string;
  extraAllowedDomains: string[];
  allowedPorts?: number[];
}

export interface LookupAddress {
  address: string;
  family: number;
}

export type LookupFn = (hostname: string) => Promise<LookupAddress[]>;

export const PROVIDER_DOMAINS: Record<ProviderName, readonly string[]> = {
  antigravity: [
    "googleapis.com",
    "accounts.google.com",
    "antigravity.google",
    "gstatic.com",
    "pki.goog",
  ],
  claude: [
    "api.anthropic.com",
    "claude.ai",
    "platform.claude.com",
    "auth.anthropic.com",
  ],
  codex: [
    "api.openai.com",
    "chatgpt.com",
    "auth.openai.com",
  ],
};

function normalizeHost(raw: string): string {
  let host = raw.trim().toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) {
    host = host.slice(1, -1);
  }
  while (host.endsWith(".")) {
    host = host.slice(0, -1);
  }
  return host;
}

function parseIpv4(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith("0")) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    value = (value * 256) + n;
  }
  return value >>> 0;
}

function inIpv4Cidr(ip: number, base: string, prefix: number): boolean {
  const baseNum = parseIpv4(base);
  if (baseNum === null) return false;
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return (ip & mask) === (baseNum & mask);
}

const BLOCKED_IPV4_CIDRS: ReadonlyArray<readonly [string, number]> = [
  ["0.0.0.0", 8],       // "This" network
  ["10.0.0.0", 8],      // RFC1918 private LAN
  ["100.64.0.0", 10],   // CGNAT & Tailscale tailnet
  ["127.0.0.0", 8],     // Loopback
  ["169.254.0.0", 16],  // Link-local & cloud metadata
  ["172.16.0.0", 12],   // RFC1918 private LAN
  ["192.0.0.0", 24],    // IETF protocol assignments
  ["192.0.2.0", 24],    // TEST-NET-1
  ["192.168.0.0", 16],  // RFC1918 private LAN
  ["198.18.0.0", 15],   // Benchmarking
  ["198.51.100.0", 24], // TEST-NET-2
  ["203.0.113.0", 24],  // TEST-NET-3
  ["224.0.0.0", 4],     // Multicast
  ["240.0.0.0", 4],     // Reserved / broadcast
];

function isPrivateIpv4Num(ip: number): boolean {
  return BLOCKED_IPV4_CIDRS.some(([base, prefix]) => inIpv4Cidr(ip, base, prefix));
}

function parseIpv6ToHextets(raw: string): number[] | null {
  const withoutZone = raw.split("%")[0]!.toLowerCase();
  const halves = withoutZone.split("::");
  if (halves.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const tokens = side.split(":");
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i]!;
      if (token.includes(".")) {
        if (i !== tokens.length - 1) return null;
        const v4 = parseIpv4(token);
        if (v4 === null) return null;
        out.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(token)) return null;
        out.push(Number.parseInt(token, 16));
      }
    }
    return out;
  };

  const left = parseSide(halves[0]!);
  if (!left) return null;
  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }
  const right = parseSide(halves[1]!);
  if (!right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

export function isPrivateOrReservedIp(rawIp: string): boolean {
  const ip = normalizeHost(rawIp);
  const v4 = parseIpv4(ip);
  if (v4 !== null) {
    return isPrivateIpv4Num(v4);
  }

  const h = parseIpv6ToHextets(ip);
  if (!h) {
    // Unparseable IP: fail closed.
    return true;
  }

  const allZeroPrefix6 = h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0;
  // ::/96 (unspecified ::, loopback ::1, and deprecated IPv4-compatible ::w.x.y.z)
  if (allZeroPrefix6) return true;

  // ::ffff:0:0/96 (IPv4-mapped IPv6)
  if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0xffff) {
    const embeddedV4 = (((h[6]! << 16) | h[7]!) >>> 0);
    return isPrivateIpv4Num(embeddedV4);
  }

  // ::ffff:0:0:0/96 (IPv4-translated, RFC 2765)
  if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0xffff && h[5] === 0) {
    return true;
  }

  // 64:ff9b::/96 (NAT64 well-known prefix)
  if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) {
    const embeddedV4 = (((h[6]! << 16) | h[7]!) >>> 0);
    return isPrivateIpv4Num(embeddedV4);
  }

  // 64:ff9b:1::/48 (Local-use NAT64, RFC 8215)
  if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0x0001) return true;
  // 2002::/16 (6to4 — embeds IPv4 address in h[1], h[2])
  if (h[0] === 0x2002) return true;
  // 2001::/32 (Teredo)
  if (h[0] === 0x2001 && h[1] === 0x0000) return true;
  // 2001:10::/28 and 2001:20::/28 (ORCHID / ORCHIDv2)
  if (h[0] === 0x2001 && ((h[1]! & 0xfff0) === 0x0010 || (h[1]! & 0xfff0) === 0x0020)) return true;

  // fc00::/7 (Unique Local Address)
  if ((h[0]! & 0xfe00) === 0xfc00) return true;
  // fe80::/10 (Link-local)
  if ((h[0]! & 0xffc0) === 0xfe80) return true;
  // fec0::/10 (Deprecated site-local)
  if ((h[0]! & 0xffc0) === 0xfec0) return true;
  // ff00::/8 (Multicast)
  if ((h[0]! & 0xff00) === 0xff00) return true;
  // 2001:db8::/32 (Documentation)
  if (h[0] === 0x2001 && h[1] === 0x0db8) return true;
  // 100::/64 (Discard-only)
  if (h[0] === 0x0100 && h[1] === 0 && h[2] === 0 && h[3] === 0) return true;

  return false;
}

export function buildAllowedDomains(policy: NetworkPolicy): string[] {
  const domains = new Set<string>();
  for (const d of policy.providers.flatMap((p) => PROVIDER_DOMAINS[p])) {
    domains.add(normalizeHost(d));
  }
  if (policy.tiloriHost) {
    domains.add(normalizeHost(policy.tiloriHost));
  }
  if (policy.mode === "allow") {
    for (const d of policy.extraAllowedDomains) {
      const clean = normalizeHost(d);
      if (clean) domains.add(clean);
    }
  }
  return [...domains];
}

export function isDomainAllowed(rawHost: string, allowedDomains: readonly string[]): boolean {
  const host = normalizeHost(rawHost);
  if (!host || host.includes("/") || host.includes(" ") || host.includes("@")) {
    return false;
  }
  for (const entry of allowedDomains) {
    const pattern = normalizeHost(entry);
    if (!pattern) continue;
    if (host === pattern || host.endsWith("." + pattern)) {
      return true;
    }
  }
  return false;
}

const defaultLookup: LookupFn = async (hostname) => {
  const rows = await dns.lookup(hostname, { all: true, verbatim: true });
  return rows.map((r) => ({ address: r.address, family: r.family }));
};

export interface ValidatedTarget {
  hostname: string;
  port: number;
  address: string;
  family: number;
}

export async function resolveAndValidateTarget(
  rawHostname: string,
  port: number,
  policy: NetworkPolicy,
  lookup: LookupFn = defaultLookup,
): Promise<ValidatedTarget> {
  const allowedPorts = policy.allowedPorts ?? [443];
  if (!Number.isInteger(port) || !allowedPorts.includes(port)) {
    throw new Error(`Port ${port} is not allowed`);
  }

  const hostname = normalizeHost(rawHostname);
  if (!hostname || hostname === "localhost" || hostname.endsWith(".localhost") || hostname.endsWith(".local") || hostname.endsWith(".ts.net")) {
    throw new Error(`Host ${rawHostname} is blocked`);
  }

  const ipFamily = net.isIP(hostname);
  if (ipFamily !== 0) {
    if (policy.mode !== "online") {
      throw new Error(`Raw IP literals are not allowed in ${policy.mode} mode`);
    }
    if (isPrivateOrReservedIp(hostname)) {
      throw new Error(`IP ${hostname} is private or reserved`);
    }
    return { hostname, port, address: hostname, family: ipFamily };
  }

  if (policy.mode === "offline" || policy.mode === "allow") {
    const allowed = buildAllowedDomains(policy);
    if (!isDomainAllowed(hostname, allowed)) {
      throw new Error(`Domain ${hostname} is not in ${policy.mode} allowlist`);
    }
  }

  const resolved = await lookup(hostname);
  if (resolved.length === 0) {
    throw new Error(`DNS lookup returned no addresses for ${hostname}`);
  }

  // Fail closed if ANY returned record points to a private/local/tailnet IP.
  for (const entry of resolved) {
    if (isPrivateOrReservedIp(entry.address)) {
      throw new Error(`Resolved IP ${entry.address} for ${hostname} is private or reserved`);
    }
  }

  // Prefer IPv4 first for broader compatibility in Docker/dual-stack hosts.
  const preferred = resolved.find((r) => r.family === 4) ?? resolved[0]!;
  return {
    hostname,
    port,
    address: preferred.address,
    family: preferred.family,
  };
}
