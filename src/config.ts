import { spawnSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { PROVIDER_NAMES, type NetworkMode, type ProviderName } from "./policy.ts";

export interface SandboxRecord {
  name: string;
  agent: string;
  environmentName: string;
  /** Enabled providers, in canonical order. Records written before multi-provider support have `provider`. */
  providers?: ProviderName[];
  provider?: ProviderName;
  mode: NetworkMode;
  allow: string[];
  port: number;
  tailscale: boolean;
  tailscaleUrl?: string;
  containerName: string;
  volumeName: string;
  imageName: string;
  tilori?: {
    url: string;
    marketUrl?: string;
    keyFile: string;
    trustServer?: boolean;
  };
  github?: ResolvedGithubConfig;
  createdAt: string;
  /** Set by `down`, cleared by `up`: `update` without a name leaves this sandbox stopped. */
  stopped?: boolean;
}

/** Sandboxes `update` acts on when no name is given. */
export function updatableRecords<T extends Pick<SandboxRecord, "stopped">>(records: T[]): T[] {
  return records.filter((r) => !r.stopped);
}

export function recordProviders(record: Pick<SandboxRecord, "provider" | "providers"> | null | undefined): ProviderName[] {
  if (record?.providers?.length) return record.providers;
  return [record?.provider ?? "antigravity"];
}

/** Parses "claude,codex" or "all" into unique providers in canonical order. */
export function parseProviderList(raw: string): ProviderName[] {
  const names = raw.toLowerCase().split(",").map((s) => s.trim()).filter(Boolean);
  if (names.length === 1 && names[0] === "all") return [...PROVIDER_NAMES];
  const unknown = names.filter((n) => !(PROVIDER_NAMES as readonly string[]).includes(n));
  if (names.length === 0 || unknown.length > 0) {
    throw new Error(`Unsupported provider "${unknown.join(", ") || raw}". Choose from: ${PROVIDER_NAMES.join(", ")} (or "all")`);
  }
  return PROVIDER_NAMES.filter((n) => names.includes(n));
}

export function sandboxImageName(providers: readonly ProviderName[]): string {
  return `agent-sandbox-${providers.join("-")}:latest`;
}

export function validateSandboxName(raw: string): string {
  const name = raw.trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9_-]{0,31}$/.test(name)) {
    throw new Error(`Invalid sandbox name "${raw}": use 1-32 lowercase letters, digits, '-' or '_'`);
  }
  return name;
}

export function stateRootDir(): string {
  const xdg = process.env.XDG_STATE_HOME || path.join(os.homedir(), ".local", "state");
  return path.join(xdg, "agent-runtime");
}

export function sandboxStateDir(name: string): string {
  return path.join(stateRootDir(), validateSandboxName(name));
}

export function sandboxPaths(name: string) {
  const dir = sandboxStateDir(name);
  const runDir = path.join(dir, "run");
  return {
    dir,
    runDir,
    recordPath: path.join(dir, "sandbox.json"),
    proxyConfigPath: path.join(dir, "proxy.json"),
    proxyPidPath: path.join(dir, "proxy.pid"),
    proxyLogPath: path.join(dir, "proxy.log"),
    proxySocketPath: path.join(runDir, "proxy.sock"),
    t3ReverseSocketPath: path.join(runDir, "t3-rev.sock"),
  };
}

export function ensureSandboxDirs(name: string) {
  const paths = sandboxPaths(name);
  fs.mkdirSync(stateRootDir(), { recursive: true, mode: 0o700 });
  fs.mkdirSync(paths.dir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(paths.runDir, { recursive: true, mode: 0o755 });
  fs.chmodSync(paths.dir, 0o700);
  fs.chmodSync(paths.runDir, 0o755);
  return paths;
}

export function loadSandboxRecord(name: string): SandboxRecord | null {
  const p = path.join(sandboxStateDir(name), "sandbox.json");
  if (!fs.existsSync(p)) return null;
  return JSON.parse(fs.readFileSync(p, "utf8")) as SandboxRecord;
}

export function saveSandboxRecord(record: SandboxRecord): void {
  const paths = ensureSandboxDirs(record.name);
  fs.writeFileSync(paths.recordPath, JSON.stringify(record, null, 2) + "\n", { mode: 0o600 });
}

export function listSandboxRecords(): SandboxRecord[] {
  const root = stateRootDir();
  if (!fs.existsSync(root)) return [];
  const records: SandboxRecord[] = [];
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const p = path.join(root, entry.name, "sandbox.json");
    if (!fs.existsSync(p)) continue;
    try {
      records.push(JSON.parse(fs.readFileSync(p, "utf8")) as SandboxRecord);
    } catch {}
  }
  return records.sort((a, b) => a.name.localeCompare(b.name));
}

function expandHome(p: string): string {
  if (p === "~") return os.homedir();
  if (p.startsWith("~/")) return path.join(os.homedir(), p.slice(2));
  return p;
}

export interface ResolvedTiloriConfig {
  url: string;
  marketUrl?: string;
  keyFile: string;
}

export interface ResolvedGithubConfig {
  tokenFile?: string;
  fromGh?: boolean;
  repos: string[];
  write: boolean;
}

const GITHUB_REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;

export function parseGithubRepos(raw: string[]): string[] {
  const normalized: string[] = [];
  for (const item of raw) {
    const trimmed = item.trim().replace(/\.git$/i, "");
    if (!trimmed) continue;
    if (trimmed === "*") {
      return ["*"];
    }
    if (!GITHUB_REPO_RE.test(trimmed)) {
      throw new Error(`Invalid GitHub repo "${item}": expected "owner/repo" or "*"`);
    }
    const lower = trimmed.toLowerCase();
    if (!normalized.includes(lower)) normalized.push(lower);
  }
  return normalized;
}

export function resolveGithubHostConfig(opts: {
  tokenFile?: string;
  fromGh?: boolean;
  repos?: string[];
  write?: boolean;
}): ResolvedGithubConfig | undefined {
  if (!opts.tokenFile && !opts.fromGh) {
    if (opts.repos && opts.repos.length > 0) {
      throw new Error(
        "`--github-repos` requires `--github-from-gh` or `--github-token-file <path>` (host-only credential)",
      );
    }
    return undefined;
  }
  if (opts.tokenFile && opts.fromGh) {
    throw new Error("Pass either `--github-from-gh` or `--github-token-file <path>`, not both");
  }

  let resolvedTokenFile: string | undefined;
  if (opts.tokenFile) {
    resolvedTokenFile = path.resolve(expandHome(opts.tokenFile));
    if (!fs.existsSync(resolvedTokenFile)) {
      throw new Error(`GitHub token file not found: ${resolvedTokenFile}`);
    }
    const token = fs.readFileSync(resolvedTokenFile, "utf8").trim();
    if (!token) {
      throw new Error(`GitHub token file is empty: ${resolvedTokenFile}`);
    }
  } else if (opts.fromGh) {
    const res = spawnSync("gh", ["auth", "token"], { encoding: "utf8" });
    if (res.status !== 0 || !(res.stdout ?? "").trim()) {
      throw new Error("`--github-from-gh` requires an active `gh auth login` session on the host");
    }
  }

  const repos = parseGithubRepos(opts.repos ?? []);
  if (repos.length === 0) {
    throw new Error(
      "GitHub proxy requires `--github-repos owner/repo,...` (or `--github-repos '*'` to allow all repos the credential can access)",
    );
  }
  return {
    ...(resolvedTokenFile ? { tokenFile: resolvedTokenFile } : {}),
    ...(opts.fromGh ? { fromGh: true } : {}),
    repos,
    write: Boolean(opts.write),
  };
}

export function resolveTiloriHostConfig(opts: {
  agent: string;
  tiloriHome?: string;
  tiloriUrl?: string;
  marketUrl?: string;
  tiloriKeyFile?: string;
}): ResolvedTiloriConfig | undefined {
  // 1. Explicit key file + URL.
  if (opts.tiloriKeyFile) {
    const keyFile = path.resolve(expandHome(opts.tiloriKeyFile));
    if (!fs.existsSync(keyFile)) {
      throw new Error(`Tilori key file not found: ${keyFile}`);
    }
    const url = opts.tiloriUrl ?? "https://tilori.ai/mcp/tilori/v1";
    return {
      url,
      marketUrl: opts.marketUrl,
      keyFile,
    };
  }

  // 2. Search candidate Tilori home directories.
  const candidates: string[] = [];
  if (opts.tiloriHome) {
    candidates.push(path.resolve(expandHome(opts.tiloriHome)));
  } else {
    const defaultHome = path.join(os.homedir(), ".config", "tilori");
    candidates.push(defaultHome);
    const defaultCfgPath = path.join(defaultHome, "config.json");
    if (fs.existsSync(defaultCfgPath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(defaultCfgPath, "utf8")) as { homes?: string[] };
        if (Array.isArray(parsed.homes)) {
          for (const h of parsed.homes) {
            if (typeof h === "string") candidates.push(path.resolve(expandHome(h)));
          }
        }
      } catch {}
    }
  }

  let foundKeyFile: string | undefined;
  let foundUrl: string | undefined = opts.tiloriUrl;
  let foundMarketUrl: string | undefined = opts.marketUrl;

  for (const dir of candidates) {
    const keyPath = path.join(dir, "agents", `${opts.agent}.key`);
    const cfgPath = path.join(dir, "config.json");
    if (fs.existsSync(keyPath) && !foundKeyFile) {
      foundKeyFile = keyPath;
    }
    if (fs.existsSync(cfgPath)) {
      try {
        const cfg = JSON.parse(fs.readFileSync(cfgPath, "utf8")) as {
          url?: string;
          market_url?: string;
        };
        if (cfg.url && !foundUrl) foundUrl = cfg.url;
        if (cfg.market_url && !foundMarketUrl) foundMarketUrl = cfg.market_url;
      } catch {}
    }
  }

  if (!foundKeyFile) {
    return undefined;
  }

  return {
    url: foundUrl ?? "https://tilori.ai/mcp/tilori/v1",
    marketUrl: foundMarketUrl,
    keyFile: foundKeyFile,
  };
}

export async function isPortAvailable(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.once("error", () => resolve(false));
    srv.once("listening", () => {
      srv.close(() => resolve(true));
    });
    srv.listen(port, "127.0.0.1");
  });
}

export async function pickPort(preferred?: number, currentOwnPort?: number): Promise<number> {
  if (preferred !== undefined) {
    if (!Number.isInteger(preferred) || preferred < 1 || preferred > 65535) {
      throw new Error(`Invalid port "${preferred}": must be an integer between 1 and 65535`);
    }
    const conflict = listSandboxRecords().find((r) => r.port === preferred && r.port !== currentOwnPort);
    if (conflict) {
      throw new Error(`Port ${preferred} is already assigned to sandbox "${conflict.name}"`);
    }
    if (preferred !== currentOwnPort && !(await isPortAvailable(preferred))) {
      throw new Error(`Port ${preferred} is already in use on 127.0.0.1`);
    }
    return preferred;
  }
  const used = new Set(listSandboxRecords().map((r) => r.port));
  for (let p = 34770; p < 34900; p++) {
    if (!used.has(p) && (await isPortAvailable(p))) {
      return p;
    }
  }
  throw new Error("Could not find an available loopback port in 34770-34899");
}
