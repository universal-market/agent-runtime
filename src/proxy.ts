import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import { Readable } from "node:stream";
import zlib from "node:zlib";
import {
  resolveAndValidateTarget,
  type LookupFn,
  type NetworkPolicy,
} from "./policy.ts";

export interface TiloriProxyConfig {
  url: string;
  marketUrl?: string;
  keyFile: string;
  localBaseUrl?: string;
}

export interface GithubProxyConfig {
  tokenFile?: string;
  fromGh?: boolean;
  repos: string[];
  write: boolean;
  localBaseUrl?: string;
  /** Override token retrieval (for testing). */
  tokenProvider?: () => string;
  /** Override upstream GitHub URLs (for testing). */
  gitBaseUrl?: string;
  apiBaseUrl?: string;
}

export interface SandboxProxyOptions {
  proxySocketPath: string;
  policy: NetworkPolicy;
  tilori?: TiloriProxyConfig;
  github?: GithubProxyConfig;
  t3Port?: number;
  /** Host-owned Unix socket (inside :ro mount) that the container connects to in reverse. */
  t3ReverseSocketPath?: string;
  lookup?: LookupFn;
  fetchFn?: typeof fetch;
  logger?: (line: string) => void;
}

export interface RunningProxy {
  close(): Promise<void>;
  proxyServer: http.Server;
  t3Bridge?: net.Server;
  t3ReverseServer?: net.Server;
}

interface StreamTicketEntry {
  real: string;
  target: string;
  expiresAt: number;
}

const MAX_BODY_BYTES = 20 * 1024 * 1024; // 20 MiB (matches Tilori/Market attachment limit)
const MAX_STREAM_TICKETS = 64;
const MAX_REVERSE_STANDBY = 16;
const CONNECT_TIMEOUT_MS = 10_000;
const IDLE_TIMEOUT_MS = 5 * 60_000;
const HTTP_FORWARD_TIMEOUT_MS = 30_000;
const REVERSE_WAIT_TIMEOUT_MS = 5_000;
const ATTACHMENT_DOWNLOAD_RE =
  /^\/api\/v1\/attachments\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:\/preview)?$/i;
const ATTACHMENT_UPLOAD_RE =
  /^\/api\/v1\/attachments\/uploads\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const GITHUB_GIT_RE =
  /^\/github\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)(\/(?:info\/refs|git-upload-pack|git-receive-pack))$/;
const GITHUB_API_REPO_RE =
  /^\/github-api\/repos\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)(\/.*)?$/;
const PATH_TRAVERSAL_RE = /(?:^|[\\/])\.\.(?:[\\/]|$)|%2e|%2f|%5c|\\/i;

const PROTECTED_GIT_REFS = new Set(["refs/heads/main", "refs/heads/master"]);

// Explicit allowlist of safe GitHub REST API write endpoints when `--github-write` is enabled.
// Keeps `main`/`master` branch protection intact (no /git/refs/*, /contents/*, /pulls/<n>/merge,
// /merges) and blocks all repo-admin mutations (/branches/<name>/protection, /keys, /hooks,
// /actions/secrets, /environments, repo-root PATCH/DELETE).
const ALLOWED_GITHUB_API_WRITES: ReadonlyArray<{ methods: readonly string[]; pattern: RegExp }> = [
  { methods: ["POST"], pattern: /^\/issues$/ },
  { methods: ["PATCH"], pattern: /^\/issues\/\d+$/ },
  { methods: ["POST"], pattern: /^\/issues\/\d+\/comments$/ },
  { methods: ["PATCH"], pattern: /^\/issues\/comments\/\d+$/ },
  { methods: ["POST"], pattern: /^\/issues\/\d+\/labels$/ },
  { methods: ["DELETE"], pattern: /^\/issues\/\d+\/labels\/[^/]+$/ },
  { methods: ["POST"], pattern: /^\/pulls$/ },
  { methods: ["PATCH"], pattern: /^\/pulls\/\d+$/ },
  { methods: ["POST"], pattern: /^\/pulls\/\d+\/comments$/ },
  { methods: ["POST"], pattern: /^\/pulls\/\d+\/comments\/\d+\/replies$/ },
  { methods: ["POST"], pattern: /^\/pulls\/\d+\/reviews$/ },
  { methods: ["POST"], pattern: /^\/pulls\/\d+\/requested_reviewers$/ },
];

function isGithubApiWriteAllowed(method: string, rest: string): boolean {
  return ALLOWED_GITHUB_API_WRITES.some(
    (rule) => rule.methods.includes(method) && rule.pattern.test(rest),
  );
}

/** Inspects a git-receive-pack request body's pkt-line ref commands and returns
 * the first protected ref (`refs/heads/main` or `refs/heads/master`) being updated,
 * or null if safe (fails closed on unsupported encoding, gzip bombs, or malformed pkt-lines). */
function findProtectedGitPushRef(body: Buffer | undefined, contentEncoding?: string): string | null {
  if (!body || body.length === 0) return null;
  const enc = (contentEncoding ?? "").trim().toLowerCase();
  let data = body;
  if (enc === "gzip") {
    data = zlib.gunzipSync(body, { maxOutputLength: MAX_BODY_BYTES });
  } else if (enc !== "" && enc !== "identity") {
    throw new Error(`Unsupported git-receive-pack content-encoding: ${enc}`);
  }
  let offset = 0;
  while (offset + 4 <= data.length) {
    const lenHex = data.subarray(offset, offset + 4).toString("ascii");
    if (!/^[0-9a-f]{4}$/i.test(lenHex)) {
      throw new Error("Malformed git-receive-pack pkt-line header");
    }
    const len = Number.parseInt(lenHex, 16);
    if (len === 0) break; // flush packet ends ref-update list before PACK data
    if (len < 4 || offset + len > data.length) {
      throw new Error("Malformed git-receive-pack pkt-line length");
    }
    const line = data.subarray(offset + 4, offset + len).toString("utf8");
    const withoutCaps = line.split("\0")[0]!.trim();
    const parts = withoutCaps.split(" ");
    // Standard receive-pack command: "<old-oid> <new-oid> <refname>"
    if (parts.length >= 3) {
      const ref = parts[2]!;
      if (PROTECTED_GIT_REFS.has(ref)) return ref;
    }
    offset += len;
  }
  return null;
}

function readSecretFile(filePath: string, label: string): string {
  const value = fs.readFileSync(filePath, "utf8").trim();
  if (!value) {
    throw new Error(`${label} file is empty: ${filePath}`);
  }
  return value;
}

function isGithubRepoAllowed(owner: string, repo: string, allowed: readonly string[]): boolean {
  const cleanOwner = owner.trim().toLowerCase();
  const cleanRepo = repo.trim().replace(/\.git$/i, "").toLowerCase();
  if (!cleanOwner || !cleanRepo || cleanOwner === "." || cleanOwner === ".." || cleanRepo === "." || cleanRepo === "..") {
    return false;
  }
  const full = `${cleanOwner}/${cleanRepo}`;
  return allowed.some((entry) => {
    const norm = entry.trim().replace(/\.git$/i, "").toLowerCase();
    return norm === "*" || norm === full;
  });
}

function parseConnectAuthority(authority: string): { host: string; port: number } | null {
  if (!authority) return null;
  if (authority.startsWith("[")) {
    const closeIdx = authority.indexOf("]");
    if (closeIdx === -1) return null;
    const host = authority.slice(1, closeIdx);
    const rest = authority.slice(closeIdx + 1);
    if (!rest.startsWith(":")) return null;
    const port = Number(rest.slice(1));
    if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
    return { host, port };
  }
  const colonIdx = authority.lastIndexOf(":");
  if (colonIdx <= 0) return null;
  const host = authority.slice(0, colonIdx);
  const port = Number(authority.slice(colonIdx + 1));
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { host, port };
}

function readTiloriKey(keyFile: string): string {
  const key = fs.readFileSync(keyFile, "utf8").trim();
  if (!key) {
    throw new Error(`Tilori key file is empty: ${keyFile}`);
  }
  return key;
}

async function readBody(req: http.IncomingMessage): Promise<Buffer | undefined> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > MAX_BODY_BYTES) {
      throw new Error("Request body too large");
    }
    chunks.push(buf);
  }
  return total > 0 ? Buffer.concat(chunks) : undefined;
}

export async function startSandboxProxy(opts: SandboxProxyOptions): Promise<RunningProxy> {
  const log = opts.logger ?? ((line: string) => console.log(`${new Date().toISOString()} ${line}`));
  const doFetch = opts.fetchFn ?? fetch;
  const tilori = opts.tilori;
  const github = opts.github;
  const localBaseUrl = (tilori?.localBaseUrl ?? github?.localBaseUrl ?? "http://127.0.0.1:8181").replace(/\/+$/, "");
  const tickets = new Map<string, StreamTicketEntry>();

  const pruneTickets = () => {
    const now = Date.now();
    for (const [k, v] of tickets) {
      if (v.expiresAt <= now) tickets.delete(k);
    }
  };

  let cachedGhToken: { value: string; expiresAt: number } | undefined;
  const resolveGithubToken = (): string => {
    if (!github) throw new Error("GitHub proxy not configured");
    if (github.tokenProvider) {
      const t = github.tokenProvider().trim();
      if (!t) throw new Error("GitHub token provider returned empty token");
      return t;
    }
    if (github.tokenFile) {
      return readSecretFile(github.tokenFile, "GitHub token");
    }
    if (github.fromGh) {
      if (cachedGhToken && cachedGhToken.expiresAt > Date.now()) {
        return cachedGhToken.value;
      }
      const token = execFileSync("gh", ["auth", "token"], { encoding: "utf8" }).trim();
      if (!token) throw new Error("`gh auth token` returned empty token on host");
      cachedGhToken = { value: token, expiresAt: Date.now() + 5 * 60_000 };
      return token;
    }
    throw new Error("GitHub proxy has no token source configured");
  };

  if (tilori) {
    // Validate key file is readable on startup.
    readTiloriKey(tilori.keyFile);
  }
  if (github) {
    resolveGithubToken();
  }

  const handleGithubRequest = async (req: http.IncomingMessage, res: http.ServerResponse) => {
    if (!github) {
      res.writeHead(403).end("GitHub proxy not configured");
      return;
    }

    const rawUrl = req.url ?? "/";
    const rawPathname = rawUrl.split("?")[0] ?? "/";
    if (PATH_TRAVERSAL_RE.test(rawPathname)) {
      log(`github deny traversal ${req.method} ${rawPathname.slice(0, 80)}`);
      res.writeHead(403).end("Forbidden");
      return;
    }

    const url = new URL(rawUrl, "http://127.0.0.1");
    const pathname = url.pathname;
    const method = (req.method ?? "GET").toUpperCase();

    // A. Git Smart HTTP pass-through: /github/<owner>/<repo>[.git]/(info/refs|git-upload-pack|git-receive-pack)
    const gitMatch = GITHUB_GIT_RE.exec(pathname);
    if (gitMatch) {
      const owner = gitMatch[1]!;
      const cleanRepo = gitMatch[2]!.replace(/\.git$/i, "");
      const gitSubpath = gitMatch[3]!;
      if (!isGithubRepoAllowed(owner, cleanRepo, github.repos)) {
        log(`github git deny repo=${owner}/${cleanRepo}`);
        res.writeHead(403).end(`Repository ${owner}/${cleanRepo} is not in the GitHub allowlist`);
        return;
      }

      let upstreamQuery = "";
      if (gitSubpath === "/info/refs") {
        const services = url.searchParams.getAll("service");
        const service = services.length === 1 ? services[0] : null;
        if (method !== "GET" || (service !== "git-upload-pack" && service !== "git-receive-pack")) {
          res.writeHead(403).end("Unsupported git info/refs request");
          return;
        }
        if (service === "git-receive-pack" && !github.write) {
          log(`github git deny write repo=${owner}/${cleanRepo} subpath=${gitSubpath}`);
          res.writeHead(403).end("GitHub proxy is read-only");
          return;
        }
        upstreamQuery = `?service=${encodeURIComponent(service)}`;
      } else {
        if (gitSubpath === "/git-receive-pack" && !github.write) {
          log(`github git deny write repo=${owner}/${cleanRepo} subpath=${gitSubpath}`);
          res.writeHead(403).end("GitHub proxy is read-only");
          return;
        }
        if (method !== "POST") {
          res.writeHead(405).end("Method Not Allowed");
          return;
        }
      }

      const body = method === "POST" ? await readBody(req) : undefined;
      if (gitSubpath === "/git-receive-pack") {
        let protectedRef: string | null;
        try {
          protectedRef = findProtectedGitPushRef(body, String(req.headers["content-encoding"] ?? ""));
        } catch (err) {
          log(`github git deny malformed receive-pack repo=${owner}/${cleanRepo}: ${(err as Error).message}`);
          res.writeHead(400).end("Malformed git-receive-pack payload");
          return;
        }
        if (protectedRef) {
          log(`github git deny protected ref=${protectedRef} repo=${owner}/${cleanRepo}`);
          res.writeHead(403).end(`Direct pushes to ${protectedRef} are blocked by the host proxy`);
          return;
        }
      }
      const token = resolveGithubToken();
      const gitBase = (github.gitBaseUrl ?? "https://github.com").replace(/\/+$/, "");
      const targetUrl = `${gitBase}/${owner}/${cleanRepo}.git${gitSubpath}${upstreamQuery}`;
      const basic = Buffer.from(`x-access-token:${token}`).toString("base64");
      const headers: Record<string, string> = {
        authorization: `Basic ${basic}`,
        "user-agent": String(req.headers["user-agent"] ?? "git/2.40.0"),
      };
      for (const k of ["content-type", "accept", "git-protocol", "content-encoding"]) {
        if (req.headers[k]) headers[k] = String(req.headers[k]);
      }

      const ac = new AbortController();
      res.on("close", () => ac.abort());
      const upstream = await fetch(targetUrl, {
        method,
        headers,
        body: body ? new Uint8Array(body) : undefined,
        signal: ac.signal,
        redirect: "error",
      });
      log(`github git ${method} ${owner}/${cleanRepo}${gitSubpath} status=${upstream.status}`);
      for (const k of ["content-type", "cache-control", "pragma", "expires"]) {
        const val = upstream.headers.get(k);
        if (val) res.setHeader(k, val);
      }
      res.writeHead(upstream.status);
      if (upstream.body) {
        Readable.fromWeb(upstream.body as any)
          .on("error", () => res.destroy())
          .pipe(res);
      } else {
        res.end();
      }
      return;
    }

    // B. GitHub REST API pass-through: /github-api/repos/<owner>/<repo>[/...]
    const apiMatch = GITHUB_API_REPO_RE.exec(pathname);
    if (apiMatch) {
      const owner = apiMatch[1]!;
      const repo = apiMatch[2]!;
      const rest = apiMatch[3] ?? "";
      if (!isGithubRepoAllowed(owner, repo, github.repos)) {
        log(`github api deny repo=${owner}/${repo}`);
        res.writeHead(403).end(`Repository ${owner}/${repo} is not in the GitHub allowlist`);
        return;
      }

      const isReadMethod = method === "GET" || method === "HEAD";
      if (!isReadMethod) {
        if (!github.write) {
          log(`github api deny method=${method} repo=${owner}/${repo}`);
          res.writeHead(403).end("GitHub proxy is read-only");
          return;
        }
        if (!isGithubApiWriteAllowed(method, rest)) {
          log(`github api deny write subpath=${method} /repos/${owner}/${repo}${rest.slice(0, 60)}`);
          res.writeHead(403).end("GitHub API write endpoint is not permitted by the host proxy");
          return;
        }
      }

      const body = method === "GET" || method === "HEAD" ? undefined : await readBody(req);
      const token = resolveGithubToken();
      const apiBase = (github.apiBaseUrl ?? "https://api.github.com").replace(/\/+$/, "");
      const targetUrl = `${apiBase}/repos/${owner}/${repo}${rest}${url.search}`;
      const headers: Record<string, string> = {
        authorization: `Bearer ${token}`,
        accept: String(req.headers.accept ?? "application/vnd.github+json"),
        "x-github-api-version": String(req.headers["x-github-api-version"] ?? "2022-11-28"),
        "user-agent": "agent-sandbox-proxy",
      };
      if (req.headers["content-type"]) {
        headers["content-type"] = String(req.headers["content-type"]);
      }
      if (req.headers["if-none-match"]) {
        headers["if-none-match"] = String(req.headers["if-none-match"]);
      }

      const ac = new AbortController();
      res.on("close", () => ac.abort());
      const upstream = await fetch(targetUrl, {
        method,
        headers,
        body: body ? new Uint8Array(body) : undefined,
        signal: ac.signal,
        redirect: "error",
      });
      log(`github api ${method} /repos/${owner}/${repo}${rest.slice(0, 60)} status=${upstream.status}`);
      for (const k of [
        "content-type",
        "cache-control",
        "etag",
        "x-ratelimit-limit",
        "x-ratelimit-remaining",
        "x-ratelimit-reset",
        "x-accepted-github-permissions",
      ]) {
        const val = upstream.headers.get(k);
        if (val) res.setHeader(k, val);
      }
      const link = upstream.headers.get("link");
      if (link) {
        res.setHeader("link", link.replaceAll(`${apiBase}/`, `${localBaseUrl}/github-api/`));
      }
      res.writeHead(upstream.status);
      if (upstream.body && method !== "HEAD") {
        Readable.fromWeb(upstream.body as any)
          .on("error", () => res.destroy())
          .pipe(res);
      } else {
        res.end();
      }
      return;
    }

    log(`github deny path ${method} ${pathname.slice(0, 80)}`);
    res.writeHead(403).end("Forbidden");
  };

  const handleTiloriRequest = async (req: http.IncomingMessage, res: http.ServerResponse) => {
    if (!tilori) {
      res.writeHead(403).end("Tilori proxy not configured");
      return;
    }

    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const pathname = url.pathname;

    // 1. Stream ticket exchange (real ticket stays on host; container gets opaque fake token).
    if (pathname === "/mcp/tilori/v1/stream-ticket" && req.method === "POST") {
      const body = await readBody(req);
      const key = readTiloriKey(tilori.keyFile);
      const targetUrl = tilori.url.replace(/\/+$/, "") + "/stream-ticket";
      const upstream = await fetch(targetUrl, {
        method: "POST",
        headers: {
          authorization: `Bearer ${key}`,
          "content-type": String(req.headers["content-type"] ?? "application/json"),
        },
        body: body ? new Uint8Array(body) : JSON.stringify({ lanes: ["tilori", "market"] }),
        redirect: "error",
      });
      if (!upstream.ok) {
        log(`tilori stream-ticket failed status=${upstream.status}`);
        res.writeHead(upstream.status).end();
        return;
      }
      const data = (await upstream.json()) as {
        ticket?: string;
        events_url?: string;
        expires_at?: string;
      };
      if (typeof data.ticket !== "string" || typeof data.events_url !== "string") {
        res.writeHead(502).end("Invalid stream-ticket response");
        return;
      }
      const eventsUrl = new URL(data.events_url);
      if (eventsUrl.protocol !== "https:") {
        res.writeHead(502).end("Upstream events_url must be HTTPS");
        return;
      }
      const eventsPort = eventsUrl.port ? Number(eventsUrl.port) : 443;
      try {
        await resolveAndValidateTarget(
          eventsUrl.hostname,
          eventsPort,
          { mode: "online", providers: opts.policy.providers, extraAllowedDomains: [], allowedPorts: [443] },
          opts.lookup,
        );
      } catch (err) {
        log(`tilori stream-ticket rejected events_url=${eventsUrl.hostname}: ${(err as Error).message}`);
        res.writeHead(502).end("Upstream events_url failed SSRF validation");
        return;
      }
      pruneTickets();
      while (tickets.size >= MAX_STREAM_TICKETS) {
        const oldest = tickets.keys().next().value;
        if (!oldest) break;
        tickets.delete(oldest);
      }
      const fake = "tst_" + crypto.randomBytes(32).toString("base64url");
      const parsedExp = data.expires_at ? Date.parse(data.expires_at) : NaN;
      const expiresAt = Number.isFinite(parsedExp) ? parsedExp : Date.now() + 5 * 60_000;
      tickets.set(fake, { real: data.ticket, target: eventsUrl.href, expiresAt });
      log("tilori stream-ticket ok");
      res
        .writeHead(200, { "content-type": "application/json" })
        .end(
          JSON.stringify({
            ticket: fake,
            events_url: `${localBaseUrl}/v1/events`,
            expires_at: data.expires_at,
          }),
        );
      return;
    }

    // 2. SSE push stream using opaque fake ticket.
    if (pathname === "/v1/events" && req.method === "GET") {
      pruneTickets();
      const fake = req.headers["tilori-stream-ticket"];
      const entry = typeof fake === "string" ? tickets.get(fake) : undefined;
      if (!entry) {
        res.writeHead(401).end("Invalid or expired stream ticket");
        return;
      }
      tickets.delete(fake as string);
      const targetUrl = new URL(entry.target);
      const targetPort = targetUrl.port ? Number(targetUrl.port) : 443;
      await resolveAndValidateTarget(
        targetUrl.hostname,
        targetPort,
        { mode: "online", providers: opts.policy.providers, extraAllowedDomains: [], allowedPorts: [443] },
        opts.lookup,
      );
      const ac = new AbortController();
      res.on("close", () => ac.abort());
      const upstream = await doFetch(entry.target, {
        headers: {
          accept: "text/event-stream",
          "tilori-stream-ticket": entry.real,
        },
        signal: ac.signal,
        redirect: "error",
      });
      log(`tilori push-stream status=${upstream.status}`);
      res.writeHead(upstream.status, {
        "content-type": upstream.headers.get("content-type") ?? "text/event-stream",
        "cache-control": "no-cache",
      });
      res.flushHeaders();
      if (upstream.body) {
        Readable.fromWeb(upstream.body as any)
          .on("error", () => res.destroy())
          .pipe(res);
      } else {
        res.end();
      }
      return;
    }

    // 3. Authenticated Tilori & Market attachment download/upload pass-through.
    const isAttachmentDownload =
      ATTACHMENT_DOWNLOAD_RE.test(pathname) && (req.method === "GET" || req.method === "HEAD");
    const isAttachmentUpload =
      ATTACHMENT_UPLOAD_RE.test(pathname) && req.method === "PUT";
    if (isAttachmentDownload || isAttachmentUpload) {
      const body = isAttachmentUpload ? await readBody(req) : undefined;
      const key = readTiloriKey(tilori.keyFile);
      const origin = new URL(tilori.url).origin;
      const targetUrl = `${origin}${pathname}`;
      const headers: Record<string, string> = {
        authorization: `Bearer ${key}`,
      };
      if (isAttachmentUpload) {
        headers["content-type"] = String(req.headers["content-type"] ?? "application/octet-stream");
      } else if (req.headers.accept) {
        headers.accept = String(req.headers.accept);
      }
      const ac = new AbortController();
      res.on("close", () => ac.abort());
      const upstream = await fetch(targetUrl, {
        method: req.method,
        headers,
        body: body ? new Uint8Array(body) : undefined,
        signal: ac.signal,
        redirect: "error",
      });
      log(`tilori attachment ${req.method} ${pathname} status=${upstream.status}`);
      for (const k of ["content-type", "content-disposition", "content-length", "cache-control"]) {
        const val = upstream.headers.get(k);
        if (val) res.setHeader(k, val);
      }
      res.writeHead(upstream.status);
      if (upstream.body && req.method !== "HEAD") {
        Readable.fromWeb(upstream.body as any)
          .on("error", () => res.destroy())
          .pipe(res);
      } else {
        res.end();
      }
      return;
    }

    // 4. Pure header-injecting pass-through for Tilori & Market MCP endpoints.
    const isTiloriMcp = pathname === "/mcp/tilori/v1";
    const isMarketMcp = pathname === "/mcp/v1" && Boolean(tilori.marketUrl);
    if ((!isTiloriMcp && !isMarketMcp) || !["POST", "GET", "DELETE"].includes(req.method ?? "")) {
      log(`denied local ${req.method} ${pathname.slice(0, 80)}`);
      res.writeHead(403).end("Forbidden");
      return;
    }

    const body = await readBody(req);
    const key = readTiloriKey(tilori.keyFile);
    const targetUrl = isTiloriMcp ? tilori.url : tilori.marketUrl!;
    const headers: Record<string, string> = {
      authorization: `Bearer ${key}`,
      accept: String(req.headers.accept ?? "application/json, text/event-stream"),
    };
    if (req.headers["content-type"]) {
      headers["content-type"] = String(req.headers["content-type"]);
    }
    for (const k of ["mcp-session-id", "mcp-protocol-version", "last-event-id", "x-um-paired"]) {
      if (req.headers[k]) headers[k] = String(req.headers[k]);
    }

    const ac = new AbortController();
    res.on("close", () => ac.abort());
    const upstream = await fetch(targetUrl, {
      method: req.method,
      headers,
      body: body ? new Uint8Array(body) : undefined,
      signal: ac.signal,
      redirect: "error",
    });

    log(`tilori ${req.method} ${pathname} status=${upstream.status}`);
    for (const k of ["content-type", "mcp-session-id", "mcp-protocol-version"]) {
      const val = upstream.headers.get(k);
      if (val) res.setHeader(k, val);
    }
    res.writeHead(upstream.status);
    if (upstream.body) {
      Readable.fromWeb(upstream.body as any)
        .on("error", () => res.destroy())
        .pipe(res);
    } else {
      res.end();
    }
  };

  const handleHttpForwardProxy = async (req: http.IncomingMessage, res: http.ServerResponse) => {
    let targetUrl: URL;
    try {
      targetUrl = new URL(req.url ?? "");
    } catch {
      res.writeHead(400).end("Bad proxy URL");
      return;
    }
    if (targetUrl.protocol !== "http:") {
      res.writeHead(403).end("Only http:// forward requests allowed; use CONNECT for HTTPS");
      return;
    }
    const port = targetUrl.port ? Number(targetUrl.port) : 80;
    const validated = await resolveAndValidateTarget(
      targetUrl.hostname,
      port,
      { ...opts.policy, allowedPorts: opts.policy.allowedPorts ?? [80, 443] },
      opts.lookup,
    );

    const forwardHeaders: http.OutgoingHttpHeaders = { ...req.headers };
    delete forwardHeaders["proxy-connection"];
    delete forwardHeaders["proxy-authorization"];
    forwardHeaders.host = targetUrl.host;

    log(`http ${req.method} ${targetUrl.hostname}:${port} -> ${validated.address}`);
    const upstreamReq = http.request(
      {
        host: validated.address,
        port: validated.port,
        family: validated.family,
        method: req.method,
        path: `${targetUrl.pathname}${targetUrl.search}`,
        headers: forwardHeaders,
        timeout: HTTP_FORWARD_TIMEOUT_MS,
      },
      (upstreamRes) => {
        res.writeHead(upstreamRes.statusCode ?? 502, upstreamRes.headers);
        upstreamRes.pipe(res);
      },
    );
    upstreamReq.on("timeout", () => {
      upstreamReq.destroy(new Error("Upstream HTTP timeout"));
    });
    upstreamReq.on("error", (err) => {
      log(`http forward error ${targetUrl.hostname}: ${err.message}`);
      if (!res.headersSent) res.writeHead(502);
      res.end();
    });
    res.on("close", () => {
      if (!upstreamReq.destroyed) upstreamReq.destroy();
    });
    req.pipe(upstreamReq);
  };

  const proxyServer = http.createServer(async (req, res) => {
    try {
      if (req.url?.startsWith("http://") || req.url?.startsWith("https://")) {
        await handleHttpForwardProxy(req, res);
      } else if (req.url?.startsWith("/github/") || req.url?.startsWith("/github-api/")) {
        await handleGithubRequest(req, res);
      } else {
        await handleTiloriRequest(req, res);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      log(`http error ${req.method} ${req.url?.slice(0, 80)}: ${msg}`);
      if (!res.headersSent) {
        res.writeHead(msg.includes("not allowed") || msg.includes("blocked") || msg.includes("private") ? 403 : 502);
      }
      res.end(msg);
    }
  });

  proxyServer.on("connect", async (req, clientSocket, head) => {
    const parsed = parseConnectAuthority(req.url ?? "");
    if (!parsed) {
      clientSocket.write("HTTP/1.1 400 Bad Request\r\n\r\n");
      clientSocket.destroy();
      return;
    }

    try {
      const validated = await resolveAndValidateTarget(
        parsed.host,
        parsed.port,
        { ...opts.policy, allowedPorts: opts.policy.allowedPorts ?? [443] },
        opts.lookup,
      );

      log(`connect allow ${parsed.host}:${parsed.port} -> ${validated.address}`);
      let connected = false;
      const upstream = net.connect({
        host: validated.address,
        port: validated.port,
        family: validated.family,
      });
      upstream.setTimeout(CONNECT_TIMEOUT_MS);

      upstream.once("connect", () => {
        connected = true;
        upstream.setTimeout(IDLE_TIMEOUT_MS);
        if (clientSocket instanceof net.Socket) {
          clientSocket.setTimeout(IDLE_TIMEOUT_MS);
        }
        clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        if (head.length > 0) upstream.write(head);
        upstream.pipe(clientSocket);
        clientSocket.pipe(upstream);
      });

      const cleanup = () => {
        upstream.destroy();
        clientSocket.destroy();
      };
      upstream.on("timeout", cleanup);
      clientSocket.on("timeout", cleanup);
      upstream.on("error", (err) => {
        log(`connect upstream error ${parsed.host}:${parsed.port}: ${err.message}`);
        if (!connected && !clientSocket.destroyed) {
          clientSocket.write("HTTP/1.1 502 Bad Gateway\r\n\r\n");
        }
        cleanup();
      });
      clientSocket.on("error", cleanup);
      upstream.on("close", () => clientSocket.destroy());
      clientSocket.on("close", () => upstream.destroy());
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      log(`connect deny ${parsed.host}:${parsed.port}: ${msg}`);
      clientSocket.write(`HTTP/1.1 403 Forbidden\r\n\r\n`);
      clientSocket.destroy();
    }
  });

  if (fs.existsSync(opts.proxySocketPath)) {
    fs.unlinkSync(opts.proxySocketPath);
  }
  await new Promise<void>((resolve, reject) => {
    proxyServer.once("error", reject);
    proxyServer.listen(opts.proxySocketPath, () => {
      proxyServer.off("error", reject);
      // Socket lives inside a 0700 host directory; 0666 allows container UID to connect cleanly on Linux & macOS.
      fs.chmodSync(opts.proxySocketPath, 0o666);
      resolve();
    });
  });

  let t3Bridge: net.Server | undefined;
  let t3ReverseServer: net.Server | undefined;
  const activeSockets = new Set<net.Socket>();
  const standbyReverse: net.Socket[] = [];
  const pendingClients: Array<{
    client: net.Socket;
    timer: ReturnType<typeof setTimeout>;
  }> = [];

  if (opts.t3Port && opts.t3ReverseSocketPath) {
    const revSocketPath = opts.t3ReverseSocketPath;
    const wirePair = (client: net.Socket, rev: net.Socket) => {
      activeSockets.add(client);
      activeSockets.add(rev);
      const cleanup = () => {
        activeSockets.delete(client);
        activeSockets.delete(rev);
        client.destroy();
        rev.destroy();
      };
      client.on("error", cleanup);
      rev.on("error", cleanup);
      client.on("close", () => {
        activeSockets.delete(client);
        rev.destroy();
      });
      rev.on("close", () => {
        activeSockets.delete(rev);
        client.destroy();
      });
      // Send 1-byte wake signal so the container opens 127.0.0.1:3773 and replenishes the standby pool.
      rev.write(Buffer.from([0x01]));
      client.pipe(rev);
      rev.pipe(client);
      client.resume();
    };

    if (fs.existsSync(revSocketPath)) {
      fs.unlinkSync(revSocketPath);
    }
    t3ReverseServer = net.createServer((rev) => {
      // If a host TCP client is already waiting for a tunnel, hand it off immediately.
      while (pendingClients.length > 0) {
        const waiter = pendingClients.shift()!;
        clearTimeout(waiter.timer);
        if (!waiter.client.destroyed) {
          wirePair(waiter.client, rev);
          return;
        }
      }
      if (standbyReverse.length >= MAX_REVERSE_STANDBY) {
        rev.destroy();
        return;
      }
      standbyReverse.push(rev);
      const removeStandby = () => {
        const idx = standbyReverse.indexOf(rev);
        if (idx >= 0) standbyReverse.splice(idx, 1);
      };
      rev.once("close", removeStandby);
      rev.once("error", () => {
        removeStandby();
        rev.destroy();
      });
    });
    await new Promise<void>((resolve, reject) => {
      t3ReverseServer!.once("error", reject);
      t3ReverseServer!.listen(revSocketPath, () => {
        t3ReverseServer!.off("error", reject);
        fs.chmodSync(revSocketPath, 0o666);
        resolve();
      });
    });

    t3Bridge = net.createServer((client) => {
      client.pause();
      while (standbyReverse.length > 0) {
        const rev = standbyReverse.shift()!;
        if (!rev.destroyed) {
          rev.removeAllListeners("close");
          rev.removeAllListeners("error");
          wirePair(client, rev);
          return;
        }
      }
      const entry = {
        client,
        timer: setTimeout(() => {
          const idx = pendingClients.indexOf(entry);
          if (idx >= 0) pendingClients.splice(idx, 1);
          client.destroy();
        }, REVERSE_WAIT_TIMEOUT_MS),
      };
      pendingClients.push(entry);
      const cancelWait = () => {
        clearTimeout(entry.timer);
        const idx = pendingClients.indexOf(entry);
        if (idx >= 0) pendingClients.splice(idx, 1);
      };
      client.once("close", cancelWait);
      client.once("error", cancelWait);
    });
    await new Promise<void>((resolve, reject) => {
      t3Bridge!.once("error", reject);
      t3Bridge!.listen({ host: "127.0.0.1", port: opts.t3Port }, () => {
        t3Bridge!.off("error", reject);
        resolve();
      });
    });
    log(`t3 reverse bridge listening 127.0.0.1:${opts.t3Port} <-> ${revSocketPath}`);
  }

  log(`proxy ready socket=${opts.proxySocketPath} mode=${opts.policy.mode} providers=${opts.policy.providers.join(",")}`);

  return {
    proxyServer,
    t3Bridge,
    t3ReverseServer,
    async close() {
      for (const p of pendingClients) {
        clearTimeout(p.timer);
        try {
          p.client.destroy();
        } catch {}
      }
      pendingClients.length = 0;
      for (const s of standbyReverse) {
        try {
          s.destroy();
        } catch {}
      }
      standbyReverse.length = 0;
      for (const s of activeSockets) {
        try {
          s.destroy();
        } catch {}
      }
      activeSockets.clear();
      proxyServer.closeAllConnections?.();
      await Promise.all([
        new Promise<void>((r) => proxyServer.close(() => r())),
        t3Bridge ? new Promise<void>((r) => t3Bridge.close(() => r())) : Promise.resolve(),
        t3ReverseServer ? new Promise<void>((r) => t3ReverseServer.close(() => r())) : Promise.resolve(),
      ]);
      for (const sockPath of [opts.proxySocketPath, opts.t3ReverseSocketPath]) {
        try {
          if (sockPath && fs.existsSync(sockPath)) fs.unlinkSync(sockPath);
        } catch {}
      }
    },
  };
}

// Standalone daemon entrypoint: `bun src/proxy.ts --config <path>`
if (import.meta.main) {
  const cfgIdx = process.argv.indexOf("--config");
  const cfgPath = cfgIdx >= 0 ? process.argv[cfgIdx + 1] : undefined;
  if (!cfgPath) {
    console.error("Usage: bun src/proxy.ts --config <proxy-config.json>");
    process.exit(1);
  }
  const config = JSON.parse(fs.readFileSync(cfgPath, "utf8")) as SandboxProxyOptions;
  const running = await startSandboxProxy(config);
  const shutdown = async () => {
    await running.close();
    process.exit(0);
  };
  process.once("SIGTERM", shutdown);
  process.once("SIGINT", shutdown);
}
