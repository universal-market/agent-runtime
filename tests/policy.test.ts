import { describe, expect, test } from "bun:test";
import {
  isDomainAllowed,
  isPrivateOrReservedIp,
  resolveAndValidateTarget,
  type LookupFn,
  type NetworkPolicy,
} from "../src/policy.ts";

describe("isPrivateOrReservedIp", () => {
  test("blocks loopback, LAN, Tailnet, metadata, and IPv4-mapped IPv6", () => {
    const blocked = [
      "0.0.0.0",
      "127.0.0.1",
      "127.255.255.254",
      "10.0.0.1",
      "172.16.0.1",
      "172.31.255.254",
      "192.168.1.1",
      "100.64.0.1",
      "100.64.10.20",
      "100.127.255.254",
      "169.254.169.254",
      "224.0.0.1",
      "255.255.255.255",
      "::",
      "::1",
      "::127.0.0.1",
      "::10.0.0.1",
      "::ffff:127.0.0.1",
      "::ffff:7f00:1",
      "::ffff:0:127.0.0.1",
      "::ffff:100.64.10.20",
      "::ffff:192.168.1.1",
      "64:ff9b::127.0.0.1",
      "64:ff9b:1::1",
      "2002:7f00:0001::1",
      "2001::1",
      "2001:10::1",
      "2001:20::1",
      "fc00::1",
      "fd7a:115c:a1e0::1", // Tailscale IPv6 ULA
      "fe80::1",
      "ff02::1",
      "not-an-ip",
    ];
    for (const ip of blocked) {
      expect(isPrivateOrReservedIp(ip), `expected ${ip} to be blocked`).toBe(true);
    }
  });

  test("allows real public IPv4 and IPv6 addresses", () => {
    const allowed = [
      "1.1.1.1",
      "8.8.8.8",
      "140.82.114.4",
      "100.63.255.254",
      "100.128.0.1",
      "172.32.0.1",
      "2606:4700:4700::1111",
      "2001:4860:4860::8888",
    ];
    for (const ip of allowed) {
      expect(isPrivateOrReservedIp(ip), `expected ${ip} to be allowed`).toBe(false);
    }
  });
});

describe("isDomainAllowed", () => {
  test("matches exact domains and subdomains only", () => {
    expect(isDomainAllowed("github.com", ["github.com"])).toBe(true);
    expect(isDomainAllowed("api.github.com", ["github.com"])).toBe(true);
    expect(isDomainAllowed("API.GITHUB.COM.", ["github.com"])).toBe(true);
    expect(isDomainAllowed("evilgithub.com", ["github.com"])).toBe(false);
    expect(isDomainAllowed("github.com.evil.org", ["github.com"])).toBe(false);
  });
});

describe("resolveAndValidateTarget", () => {
  const publicLookup: LookupFn = async () => [{ address: "140.82.114.4", family: 4 }];

  test("offline mode allows only the single active provider and Tilori host, ignoring extraAllowedDomains", async () => {
    const policy: NetworkPolicy = {
      mode: "offline",
      providers: ["antigravity"],
      tiloriHost: "tilori.ai",
      extraAllowedDomains: ["github.com"],
    };
    const ok = await resolveAndValidateTarget("generativelanguage.googleapis.com", 443, policy, publicLookup);
    expect(ok.address).toBe("140.82.114.4");

    const okTilori = await resolveAndValidateTarget("tilori.ai", 443, policy, publicLookup);
    expect(okTilori.hostname).toBe("tilori.ai");

    await expect(resolveAndValidateTarget("github.com", 443, policy, publicLookup)).rejects.toThrow();
    await expect(resolveAndValidateTarget("docs.google.com", 443, policy, publicLookup)).rejects.toThrow();
    await expect(resolveAndValidateTarget("api.openai.com", 443, policy, publicLookup)).rejects.toThrow();
    await expect(resolveAndValidateTarget("api.anthropic.com", 443, policy, publicLookup)).rejects.toThrow();
  });

  test("allow mode permits extra domains on top of offline allowlist", async () => {
    const policy: NetworkPolicy = {
      mode: "allow",
      providers: ["antigravity"],
      tiloriHost: "tilori.ai",
      extraAllowedDomains: ["github.com", "npmjs.org"],
    };
    await expect(resolveAndValidateTarget("api.github.com", 443, policy, publicLookup)).resolves.toMatchObject({
      hostname: "api.github.com",
      address: "140.82.114.4",
    });
    await expect(resolveAndValidateTarget("evil.example", 443, policy, publicLookup)).rejects.toThrow();
  });

  test("online mode allows public domains but blocks tailnet, localhost, private DNS, and non-HTTPS ports", async () => {
    const policy: NetworkPolicy = {
      mode: "online",
      providers: ["antigravity"],
      extraAllowedDomains: [],
    };

    await expect(resolveAndValidateTarget("github.com", 443, policy, publicLookup)).resolves.toMatchObject({
      address: "140.82.114.4",
    });

    // Block Tailnet MagicDNS, localhost, and disallowed ports
    await expect(resolveAndValidateTarget("host.example-tailnet.ts.net", 443, policy, publicLookup)).rejects.toThrow();
    await expect(resolveAndValidateTarget("localhost", 443, policy, publicLookup)).rejects.toThrow();
    await expect(resolveAndValidateTarget("github.com", 22, policy, publicLookup)).rejects.toThrow();
    await expect(resolveAndValidateTarget("100.64.10.20", 443, policy, publicLookup)).rejects.toThrow();

    // Fail closed if ANY returned DNS record is private (multi-record / rebinding defense)
    const mixedLookup: LookupFn = async () => [
      { address: "140.82.114.4", family: 4 },
      { address: "127.0.0.1", family: 4 },
    ];
    await expect(resolveAndValidateTarget("rebind.example", 443, policy, mixedLookup)).rejects.toThrow();
  });
});
