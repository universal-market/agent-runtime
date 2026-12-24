import { afterEach, describe, expect, test } from "bun:test";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { startSandboxProxy, type RunningProxy } from "../src/proxy.ts";

let cleanupFns: Array<() => Promise<void>> = [];

afterEach(async () => {
  for (const fn of cleanupFns.reverse()) {
    await fn();
  }
  cleanupFns = [];
});

function sendRawConnect(socketPath: string, authority: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const client = net.connect(socketPath, () => {
      client.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`);
    });
    let buf = "";
    client.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      if (buf.includes("\r\n\r\n")) {
        client.destroy();
        resolve(buf.split("\r\n")[0]!);
      }
    });
    client.on("error", reject);
  });
}

function unixHttpRequest(
  socketPath: string,
  method: string,
  reqPath: string,
  headers: Record<string, string>,
  body?: string,
): Promise<{ status: number; body: string; headers: http.IncomingHttpHeaders }> {
  return new Promise((resolve, reject) => {
    const req = http.request({ socketPath, method, path: reqPath, headers }, (res) => {
      let data = "";
      res.setEncoding("utf8");
      res.on("data", (c) => (data += c));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body: data, headers: res.headers }));
    });
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

describe("startSandboxProxy", () => {
  test("blocks private/tailnet CONNECT and offline disallowed domains, while injecting host Tilori key", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agent-runtime-test-"));
    cleanupFns.push(async () => fs.rmSync(tmpDir, { recursive: true, force: true }));

    // Mock upstream Tilori MCP server on host.
    let seenAuth = "";
    let seenBody = "";
    const upstream = http.createServer(async (req, res) => {
      seenAuth = String(req.headers.authorization ?? "");
      if (req.url === "/mcp/tilori/v1/stream-ticket" && req.method === "POST") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            ticket: "tst_real_upstream_ticket_never_leaked_12345",
            events_url: "https://events.tilori.ai/v1/events",
            expires_at: new Date(Date.now() + 60_000).toISOString(),
          }),
        );
        return;
      }
      if (req.url === "/api/v1/attachments/00000000-0000-4000-8000-000000000001" && req.method === "GET") {
        res.writeHead(200, { "content-type": "text/plain" });
        res.end("attachment-bytes-ok");
        return;
      }
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(Buffer.from(c));
      seenBody = Buffer.concat(chunks).toString("utf8");
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, echo: JSON.parse(seenBody) }));
    });
    await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", () => r()));
    cleanupFns.push(() => new Promise<void>((r) => upstream.close(() => r())));
    const upstreamPort = (upstream.address() as net.AddressInfo).port;

    const keyFile = path.join(tmpDir, "do.key");
    fs.writeFileSync(keyFile, "real-secret-tilori-key-123\n", { mode: 0o600 });
    const proxySock = path.join(tmpDir, "proxy.sock");

    const proxy: RunningProxy = await startSandboxProxy({
      proxySocketPath: proxySock,
      policy: {
        mode: "offline",
        providers: ["antigravity"],
        tiloriHost: "tilori.ai",
        extraAllowedDomains: [],
      },
      tilori: {
        url: `http://127.0.0.1:${upstreamPort}/mcp/tilori/v1`,
        keyFile,
      },
      lookup: async () => [{ address: "140.82.114.4", family: 4 }],
      logger: () => {},
    });
    cleanupFns.push(() => proxy.close());

    // 1. Private / Tailnet / offline-disallowed CONNECT must be denied.
    expect(await sendRawConnect(proxySock, "127.0.0.1:443")).toContain("403");
    expect(await sendRawConnect(proxySock, "100.64.10.20:443")).toContain("403");
    expect(await sendRawConnect(proxySock, "host.example-tailnet.ts.net:443")).toContain("403");
    expect(await sendRawConnect(proxySock, "github.com:443")).toContain("403");

    // 2. Tilori MCP request gets host key injected (container's dummy token is ignored) with zero body mutation.
    const payload = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" });
    const res = await unixHttpRequest(
      proxySock,
      "POST",
      "/mcp/tilori/v1",
      {
        "content-type": "application/json",
        authorization: "Bearer proxy-managed",
      },
      payload,
    );
    expect(res.status).toBe(200);
    expect(seenAuth).toBe("Bearer real-secret-tilori-key-123");
    expect(seenBody).toBe(payload);

    // 3. Stream ticket swap returns valid 47-char tst_<43 base64url> fake token and never leaks real ticket.
    const ticketRes = await unixHttpRequest(
      proxySock,
      "POST",
      "/mcp/tilori/v1/stream-ticket",
      { "content-type": "application/json" },
      JSON.stringify({ lanes: ["tilori", "market"] }),
    );
    expect(ticketRes.status).toBe(200);
    const ticketBody = JSON.parse(ticketRes.body) as { ticket: string; events_url: string };
    expect(ticketBody.ticket).toMatch(/^tst_[A-Za-z0-9_-]{43}$/);
    expect(ticketBody.ticket).not.toBe("tst_real_upstream_ticket_never_leaked_12345");
    expect(ticketBody.events_url).toBe("http://127.0.0.1:8181/v1/events");

    // 4. Tilori attachment download injects host key; invalid attachment paths are denied.
    const attRes = await unixHttpRequest(
      proxySock,
      "GET",
      "/api/v1/attachments/00000000-0000-4000-8000-000000000001",
      {},
    );
    expect(attRes.status).toBe(200);
    expect(attRes.body).toBe("attachment-bytes-ok");
    expect(seenAuth).toBe("Bearer real-secret-tilori-key-123");
    const badAtt = await unixHttpRequest(proxySock, "GET", "/api/v1/attachments/not-a-uuid", {});
    expect(badAtt.status).toBe(403);

    // 5. Unknown local paths are rejected.
    const denied = await unixHttpRequest(proxySock, "POST", "/v1/responses", { "content-type": "application/json" }, "{}");
    expect(denied.status).toBe(403);
  });

  test("proxies GitHub Git Smart HTTP & REST API with host-only token, repo allowlist, and read-only enforcement", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agent-runtime-gh-test-"));
    cleanupFns.push(async () => fs.rmSync(tmpDir, { recursive: true, force: true }));

    let lastGitAuth = "";
    let lastGitUrl = "";
    const fakeGit = http.createServer((req, res) => {
      lastGitAuth = String(req.headers.authorization ?? "");
      lastGitUrl = `${req.method} ${req.url}`;
      res.writeHead(200, { "content-type": "application/x-git-upload-pack-advertisement" });
      res.end("git-ok");
    });
    await new Promise<void>((r) => fakeGit.listen(0, "127.0.0.1", () => r()));
    cleanupFns.push(() => new Promise<void>((r) => fakeGit.close(() => r())));
    const gitPort = (fakeGit.address() as net.AddressInfo).port;

    let lastApiAuth = "";
    let lastApiAccept = "";
    let lastApiUrl = "";
    const fakeApi = http.createServer((req, res) => {
      lastApiAuth = String(req.headers.authorization ?? "");
      lastApiAccept = String(req.headers.accept ?? "");
      lastApiUrl = `${req.method} ${req.url}`;
      res.writeHead(200, {
        "content-type": "application/json",
        link: `<http://127.0.0.1:${apiPort}/repos/universal-market/agent-runtime/pulls?page=2>; rel="next"`,
      });
      res.end(JSON.stringify({ pr: 20 }));
    });
    await new Promise<void>((r) => fakeApi.listen(0, "127.0.0.1", () => r()));
    cleanupFns.push(() => new Promise<void>((r) => fakeApi.close(() => r())));
    const apiPort = (fakeApi.address() as net.AddressInfo).port;

    const tokenFile = path.join(tmpDir, "github.token");
    fs.writeFileSync(tokenFile, "github_pat_secret_never_in_container\n", { mode: 0o600 });

    // Read-only proxy scoped to universal-market/agent-runtime.
    const roSock = path.join(tmpDir, "proxy-ro.sock");
    const roProxy = await startSandboxProxy({
      proxySocketPath: roSock,
      policy: { mode: "online", providers: ["antigravity"], extraAllowedDomains: [] },
      github: {
        tokenFile,
        repos: ["universal-market/agent-runtime"],
        write: false,
        gitBaseUrl: `http://127.0.0.1:${gitPort}`,
        apiBaseUrl: `http://127.0.0.1:${apiPort}`,
      },
      logger: () => {},
    });
    cleanupFns.push(() => roProxy.close());

    const expectedBasic = `Basic ${Buffer.from("x-access-token:github_pat_secret_never_in_container").toString("base64")}`;

    // Allowed git-upload-pack read works and injects Basic auth.
    const gitRead = await unixHttpRequest(
      roSock,
      "GET",
      "/github/universal-market/agent-runtime/info/refs?service=git-upload-pack",
      {},
    );
    expect(gitRead.status).toBe(200);
    expect(gitRead.body).toBe("git-ok");
    expect(lastGitAuth).toBe(expectedBasic);
    expect(lastGitUrl).toBe("GET /universal-market/agent-runtime.git/info/refs?service=git-upload-pack");

    // git-receive-pack (push) is blocked in read-only mode.
    expect(
      (
        await unixHttpRequest(
          roSock,
          "GET",
          "/github/universal-market/agent-runtime.git/info/refs?service=git-receive-pack",
          {},
        )
      ).status,
    ).toBe(403);
    expect(
      (await unixHttpRequest(roSock, "POST", "/github/universal-market/agent-runtime.git/git-receive-pack", {}, "x"))
        .status,
    ).toBe(403);

    // Non-allowlisted repo is blocked for both git and REST API.
    expect(
      (
        await unixHttpRequest(
          roSock,
          "GET",
          "/github/universal-market/private-repo.git/info/refs?service=git-upload-pack",
          {},
        )
      ).status,
    ).toBe(403);
    expect(
      (await unixHttpRequest(roSock, "GET", "/github-api/repos/universal-market/private-repo/pulls/1", {})).status,
    ).toBe(403);

    // Allowed REST API GET injects Bearer token, preserves Accept, and rewrites Link header.
    const apiRead = await unixHttpRequest(
      roSock,
      "GET",
      "/github-api/repos/universal-market/agent-runtime/pulls/1",
      { accept: "application/vnd.github.v3.diff" },
    );
    expect(apiRead.status).toBe(200);
    expect(lastApiAuth).toBe("Bearer github_pat_secret_never_in_container");
    expect(lastApiAccept).toBe("application/vnd.github.v3.diff");
    expect(lastApiUrl).toBe("GET /repos/universal-market/agent-runtime/pulls/1");
    expect(apiRead.headers.link).toBe(
      '<http://127.0.0.1:8181/github-api/repos/universal-market/agent-runtime/pulls?page=2>; rel="next"',
    );

    // Duplicate `service` query parameter smuggling must be rejected.
    expect(
      (
        await unixHttpRequest(
          roSock,
          "GET",
          "/github/universal-market/agent-runtime.git/info/refs?service=git-upload-pack&service=git-receive-pack",
          {},
        )
      ).status,
    ).toBe(403);

    // Valid URL-encoded slashes in query strings (e.g., ?ref=feature%2Fexample) must be allowed.
    expect(
      (
        await unixHttpRequest(
          roSock,
          "GET",
          "/github-api/repos/universal-market/agent-runtime/contents/src/proxy.ts?ref=feature%2Fexample",
          {},
        )
      ).status,
    ).toBe(200);

    // Write REST API and path traversal are blocked in read-only mode.
    expect(
      (
        await unixHttpRequest(
          roSock,
          "POST",
          "/github-api/repos/universal-market/agent-runtime/issues/20/comments",
          { "content-type": "application/json" },
          JSON.stringify({ body: "hi" }),
        )
      ).status,
    ).toBe(403);
    expect(
      (
        await unixHttpRequest(
          roSock,
          "GET",
          "/github-api/repos/universal-market/agent-runtime/../../universal-market/private-repo/pulls/1",
          {},
        )
      ).status,
    ).toBe(403);

    // Write-enabled proxy allows git-receive-pack on feature branches & blocks main/master pushes.
    const rwSock = path.join(tmpDir, "proxy-rw.sock");
    const rwProxy = await startSandboxProxy({
      proxySocketPath: rwSock,
      policy: { mode: "online", providers: ["antigravity"], extraAllowedDomains: [] },
      github: {
        tokenProvider: () => "github_pat_from_provider",
        repos: ["universal-market/agent-runtime"],
        write: true,
        gitBaseUrl: `http://127.0.0.1:${gitPort}`,
        apiBaseUrl: `http://127.0.0.1:${apiPort}`,
      },
      logger: () => {},
    });
    cleanupFns.push(() => rwProxy.close());

    const makePktLine = (s: string) => `${(s.length + 4).toString(16).padStart(4, "0")}${s}`;
    const oid0 = "0".repeat(40);
    const oid1 = "a".repeat(40);
    const featurePushBody = makePktLine(`${oid0} ${oid1} refs/heads/feature/example\0report-status\n`) + "0000PACK";
    const mainPushBody = makePktLine(`${oid0} ${oid1} refs/heads/main\0report-status\n`) + "0000PACK";
    const masterPushBody = makePktLine(`${oid0} ${oid1} refs/heads/master\0report-status\n`) + "0000PACK";

    expect(
      (
        await unixHttpRequest(
          rwSock,
          "POST",
          "/github/universal-market/agent-runtime.git/git-receive-pack",
          {},
          featurePushBody,
        )
      ).status,
    ).toBe(200);
    expect(
      (
        await unixHttpRequest(
          rwSock,
          "POST",
          "/github/universal-market/agent-runtime.git/git-receive-pack",
          {},
          mainPushBody,
        )
      ).status,
    ).toBe(403);
    expect(
      (
        await unixHttpRequest(
          rwSock,
          "POST",
          "/github/universal-market/agent-runtime.git/git-receive-pack",
          {},
          masterPushBody,
        )
      ).status,
    ).toBe(403);
    // Unsupported content-encoding on git-receive-pack is rejected (fail closed).
    expect(
      (
        await unixHttpRequest(
          rwSock,
          "POST",
          "/github/universal-market/agent-runtime.git/git-receive-pack",
          { "content-encoding": "br" },
          featurePushBody,
        )
      ).status,
    ).toBe(400);

    // Safe collaboration REST writes are allowed; main-mutating & repo-admin writes are denied.
    expect(
      (
        await unixHttpRequest(
          rwSock,
          "POST",
          "/github-api/repos/universal-market/agent-runtime/issues/20/comments",
          { "content-type": "application/json" },
          JSON.stringify({ body: "ok" }),
        )
      ).status,
    ).toBe(200);
    expect(
      (
        await unixHttpRequest(
          rwSock,
          "POST",
          "/github-api/repos/universal-market/agent-runtime/pulls",
          { "content-type": "application/json" },
          JSON.stringify({ title: "t", head: "b", base: "main" }),
        )
      ).status,
    ).toBe(200);
    for (const [m, p] of [
      ["PATCH", "/github-api/repos/universal-market/agent-runtime/git/refs/heads/main"],
      ["PUT", "/github-api/repos/universal-market/agent-runtime/pulls/1/merge"],
      ["PUT", "/github-api/repos/universal-market/agent-runtime/contents/README.md"],
      ["DELETE", "/github-api/repos/universal-market/agent-runtime/branches/main/protection"],
      ["PATCH", "/github-api/repos/universal-market/agent-runtime"],
      ["DELETE", "/github-api/repos/universal-market/agent-runtime"],
      ["POST", "/github-api/repos/universal-market/agent-runtime/keys"],
      ["POST", "/github-api/repos/universal-market/agent-runtime/hooks"],
      ["PUT", "/github-api/repos/universal-market/agent-runtime/actions/secrets/FOO"],
    ] as const) {
      expect(
        (await unixHttpRequest(rwSock, m, p, { "content-type": "application/json" }, "{}")).status,
        `expected ${m} ${p} to be denied`,
      ).toBe(403);
    }
  });

  test("bridges T3 over reverse Unix tunnel, proxies /mcp/v1 & /v1/events, rejects SSRF events_url, and blocks private HTTP forward", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agent-runtime-extra-test-"));
    cleanupFns.push(async () => fs.rmSync(tmpDir, { recursive: true, force: true }));

    // 1. Mock Tilori + Market server (supports configurable events_url to test SSRF rejection).
    let nextEventsUrl = "https://events.tilori.ai/v1/events";
    let marketSeenAuth = "";
    const upstream = http.createServer(async (req, res) => {
      if (req.url === "/mcp/tilori/v1/stream-ticket" && req.method === "POST") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            ticket: "tst_real_upstream_ticket_123",
            events_url: nextEventsUrl,
            expires_at: new Date(Date.now() + 60_000).toISOString(),
          }),
        );
        return;
      }
      if (req.url === "/mcp/v1" && req.method === "POST") {
        marketSeenAuth = String(req.headers.authorization ?? "");
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ market: "ok" }));
        return;
      }
      res.writeHead(404).end();
    });
    await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", () => r()));
    cleanupFns.push(() => new Promise<void>((r) => upstream.close(() => r())));
    const upstreamPort = (upstream.address() as net.AddressInfo).port;

    // 2. Mock container-local T3 HTTP server.
    const fakeT3 = http.createServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ authenticated: false, reverse: true }));
    });
    await new Promise<void>((r) => fakeT3.listen(0, "127.0.0.1", () => r()));
    cleanupFns.push(() => new Promise<void>((r) => fakeT3.close(() => r())));
    const fakeT3Port = (fakeT3.address() as net.AddressInfo).port;

    // Pick a free host port for the reverse T3 bridge.
    const probe = net.createServer();
    await new Promise<void>((r) => probe.listen(0, "127.0.0.1", () => r()));
    const hostT3Port = (probe.address() as net.AddressInfo).port;
    await new Promise<void>((r) => probe.close(() => r()));

    const keyFile = path.join(tmpDir, "do.key");
    fs.writeFileSync(keyFile, "real-market-key-xyz\n", { mode: 0o600 });
    const proxySock = path.join(tmpDir, "proxy.sock");
    const revSock = path.join(tmpDir, "t3-rev.sock");

    let seenSseTicket = "";
    const proxy = await startSandboxProxy({
      proxySocketPath: proxySock,
      policy: { mode: "online", providers: ["antigravity"], tiloriHost: "tilori.ai", extraAllowedDomains: [] },
      tilori: {
        url: `http://127.0.0.1:${upstreamPort}/mcp/tilori/v1`,
        marketUrl: `http://127.0.0.1:${upstreamPort}/mcp/v1`,
        keyFile,
      },
      t3Port: hostT3Port,
      t3ReverseSocketPath: revSock,
      lookup: async (host) =>
        host === "internal.evil"
          ? [{ address: "100.64.0.1", family: 4 }]
          : [{ address: "140.82.114.4", family: 4 }],
      fetchFn: (async (input: string | URL | Request, init?: RequestInit) => {
        const urlStr = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
        if (urlStr === "https://events.tilori.ai/v1/events") {
          const hdrs = new Headers(init?.headers);
          seenSseTicket = hdrs.get("tilori-stream-ticket") ?? "";
          return new Response("data: hello\n\n", {
            status: 200,
            headers: { "content-type": "text/event-stream" },
          });
        }
        return fetch(input, init);
      }) as typeof fetch,
      logger: () => {},
    });
    cleanupFns.push(() => proxy.close());

    // Simulate container connecting outbound to host-owned :ro t3-rev.sock.
    const containerRev = net.connect(revSock);
    containerRev.once("data", (chunk) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      expect(buf[0]).toBe(0x01);
      const rest = buf.subarray(1);
      containerRev.pause();
      const local = net.connect({ host: "127.0.0.1", port: fakeT3Port }, () => {
        if (rest.length > 0) local.write(rest);
        containerRev.pipe(local);
        local.pipe(containerRev);
        containerRev.resume();
      });
      cleanupFns.push(async () => {
        local.destroy();
        containerRev.destroy();
      });
    });

    // Host connects to 127.0.0.1:<hostT3Port> and reaches fakeT3 via the reverse tunnel!
    const t3Res = await fetch(`http://127.0.0.1:${hostT3Port}/api/auth/session`);
    expect(t3Res.status).toBe(200);
    expect(await t3Res.json()).toEqual({ authenticated: false, reverse: true });

    // /mcp/v1 Market pass-through injects host key.
    const mktRes = await unixHttpRequest(proxySock, "POST", "/mcp/v1", { "content-type": "application/json" }, "{}");
    expect(mktRes.status).toBe(200);
    expect(marketSeenAuth).toBe("Bearer real-market-key-xyz");

    // /v1/events SSE stream swaps fake ticket for real ticket and rejects replay.
    const tRes = await unixHttpRequest(proxySock, "POST", "/mcp/tilori/v1/stream-ticket", {}, "{}");
    expect(tRes.status).toBe(200);
    const { ticket } = JSON.parse(tRes.body) as { ticket: string };
    const sseRes = await unixHttpRequest(proxySock, "GET", "/v1/events", { "tilori-stream-ticket": ticket });
    expect(sseRes.status).toBe(200);
    expect(sseRes.body).toBe("data: hello\n\n");
    expect(seenSseTicket).toBe("tst_real_upstream_ticket_123");
    // Ticket is single-use.
    expect((await unixHttpRequest(proxySock, "GET", "/v1/events", { "tilori-stream-ticket": ticket })).status).toBe(401);

    // SSRF events_url pointing to Tailnet/private IP is rejected with 502.
    nextEventsUrl = "https://internal.evil/v1/events";
    expect((await unixHttpRequest(proxySock, "POST", "/mcp/tilori/v1/stream-ticket", {}, "{}")).status).toBe(502);

    // HTTP forward proxy blocks private IPs.
    const fwdDenied = await unixHttpRequest(proxySock, "GET", "http://127.0.0.1:80/secret", {});
    expect(fwdDenied.status).toBe(403);
  });
});
