import { execFileSync, spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  ensureSandboxDirs,
  listSandboxRecords,
  loadSandboxRecord,
  parseProviderList,
  pickPort,
  recordProviders,
  resolveGithubHostConfig,
  resolveTiloriHostConfig,
  sandboxImageName,
  sandboxPaths,
  sandboxStateDir,
  saveSandboxRecord,
  updatableRecords,
  validateSandboxName,
  type SandboxRecord,
} from "./config.ts";
import type { NetworkMode, ProviderName } from "./policy.ts";
import type { SandboxProxyOptions } from "./proxy.ts";

const REPO_ROOT = path.resolve(import.meta.dir, "..");

function die(msg: string): never {
  console.error(`error: ${msg}`);
  process.exit(1);
}

function run(cmd: string, args: string[], opts?: { cwd?: string; inherit?: boolean; allowFail?: boolean }): string {
  const res = spawnSync(cmd, args, {
    cwd: opts?.cwd,
    stdio: opts?.inherit ? "inherit" : ["ignore", "pipe", "pipe"],
    encoding: "utf8",
  });
  if (res.status !== 0 && !opts?.allowFail) {
    const stderr = (res.stderr ?? "").trim();
    const stdout = (res.stdout ?? "").trim();
    die(`${cmd} ${args.join(" ")} failed${stderr ? `: ${stderr}` : stdout ? `: ${stdout}` : ""}`);
  }
  return (res.stdout ?? "").trim();
}

function commandExists(cmd: string): boolean {
  return spawnSync("which", [cmd], { stdio: "ignore" }).status === 0;
}

function hostGitConfig(key: string): string {
  return spawnSync("git", ["config", "--global", key], { encoding: "utf8" }).stdout?.trim() ?? "";
}

function isProcessAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function isContainerRunning(containerName: string): boolean {
  const out = run("docker", ["inspect", "-f", "{{.State.Running}}", containerName], { allowFail: true });
  return out === "true";
}

function dockerImageExists(imageName: string): boolean {
  return spawnSync("docker", ["image", "inspect", imageName], { stdio: "ignore" }).status === 0;
}

function findFlag(args: string[], flag: string): string | undefined {
  for (let i = 0; i < args.length; i++) {
    if (args[i] === flag) return args[i + 1];
    if (args[i]?.startsWith(`${flag}=`)) return args[i]!.slice(flag.length + 1);
  }
  return undefined;
}

function hasFlag(args: string[], flag: string): boolean {
  return args.includes(flag);
}

function findPositionals(args: string[], valueFlags: readonly string[]): string[] {
  const valueSet = new Set(valueFlags);
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === "--") {
      out.push(...args.slice(i + 1));
      break;
    }
    if (a.startsWith("-")) {
      if (!a.includes("=") && valueSet.has(a)) {
        i += 1; // skip value belonging to this flag
      }
      continue;
    }
    out.push(a);
  }
  return out;
}

const UP_VALUE_FLAGS = [
  "--provider",
  "--providers",
  "--allow",
  "--agent",
  "--env-name",
  "--port",
  "--memory",
  "--cpus",
  "--persona",
  "--tilori-home",
  "--tilori-url",
  "--market-url",
  "--tilori-key-file",
  "--github-token-file",
  "--github-repos",
  "--t3-runtime",
  "--tilori-t3",
  "--agy-bin",
] as const;

const PAIR_VALUE_FLAGS = ["--ttl", "--label", "--access"] as const;
const UPDATE_VALUE_FLAGS = ["--t3-runtime", "--tilori-t3", "--agy-bin"] as const;

function providersFromFlags(args: string[], fallback: ProviderName[]): ProviderName[] {
  const raw = findFlag(args, "--providers") ?? findFlag(args, "--provider");
  if (raw === undefined) return fallback;
  try {
    return parseProviderList(raw);
  } catch (err) {
    die((err as Error).message);
  }
}

function detectT3RuntimeDir(explicit?: string): string {
  if (explicit) {
    const resolved = path.resolve(explicit);
    if (!fs.existsSync(path.join(resolved, "t3"))) {
      die(`T3 runtime binary not found at ${path.join(resolved, "t3")}`);
    }
    return resolved;
  }
  if (process.env.T3_RUNTIME_DIR) {
    return detectT3RuntimeDir(process.env.T3_RUNTIME_DIR);
  }
  const runtimeRoot = path.join(os.homedir(), ".t3", "runtime");
  const versionsDir = path.join(runtimeRoot, "versions");
  if (!fs.existsSync(versionsDir)) {
    die(`Could not locate T3 runtime in ${versionsDir}. Pass --t3-runtime <dir> or set T3_RUNTIME_DIR.`);
  }
  // Prefer the host's currently active T3 version so sandboxes stay in sync with the host.
  const statePath = path.join(runtimeRoot, "service-state.json");
  if (fs.existsSync(statePath)) {
    try {
      const state = JSON.parse(fs.readFileSync(statePath, "utf8")) as { activeVersion?: string };
      if (state.activeVersion) {
        const activeDir = path.join(versionsDir, state.activeVersion);
        if (fs.existsSync(path.join(activeDir, "t3"))) {
          return activeDir;
        }
      }
    } catch {}
  }
  const entries = fs
    .readdirSync(versionsDir, { withFileTypes: true })
    .filter((d) => d.isDirectory() && fs.existsSync(path.join(versionsDir, d.name, "t3")))
    .map((d) => ({
      name: d.name,
      dir: path.join(versionsDir, d.name),
      mtime: fs.statSync(path.join(versionsDir, d.name, "t3")).mtimeMs,
    }))
    .sort((a, b) => b.mtime - a.mtime);
  if (entries.length === 0) {
    die(`No installed T3 runtime found in ${versionsDir}. Pass --t3-runtime <dir>.`);
  }
  return entries[0]!.dir;
}

function detectTiloriT3Dir(explicit?: string): string {
  const candidates = [
    explicit,
    process.env.TILORI_T3_DIR,
    path.resolve(REPO_ROOT, "..", "tilori-t3"),
  ].filter((x): x is string => Boolean(x));

  for (const dir of candidates) {
    const resolved = path.resolve(dir);
    if (fs.existsSync(path.join(resolved, "src", "main.ts"))) {
      return resolved;
    }
  }
  die("Could not locate tilori-t3 checkout (expected ../tilori-t3). Pass --tilori-t3 <dir> or set TILORI_T3_DIR.");
}

function detectAgyBin(explicit?: string): string {
  const candidates = [
    explicit,
    process.env.AGY_BIN,
    path.join(os.homedir(), ".local", "bin", "agy"),
  ].filter((x): x is string => Boolean(x));

  for (const p of candidates) {
    const resolved = path.resolve(p);
    if (fs.existsSync(resolved)) return resolved;
  }
  const fromPath = run("which", ["agy"], { allowFail: true });
  if (fromPath) return fromPath;
  die("Could not locate `agy` binary for PROVIDER=antigravity. Pass --agy-bin <path> or set AGY_BIN.");
}

function ensureNetImage(rebuild = false): string {
  const imageName = "agent-sandbox-net:latest";
  if (!rebuild && dockerImageExists(imageName)) return imageName;
  console.log(`Building ${imageName}...`);
  run(
    "docker",
    ["build", "-f", path.join(REPO_ROOT, "docker", "Dockerfile.net"), "-t", imageName, path.join(REPO_ROOT, "docker")],
    { inherit: true },
  );
  return imageName;
}

async function startNetFirewallSidecar(name: string, rebuild = false): Promise<string> {
  const netContainer = `agent-sandbox-net-${name}`;
  const netImage = ensureNetImage(rebuild);
  run("docker", ["rm", "-f", netContainer], { allowFail: true });
  run("docker", [
    "run",
    "--name", netContainer,
    "--rm",
    "-d",
    "--read-only",
    "--cap-drop", "ALL",
    "--cap-add", "NET_ADMIN",
    "--security-opt", "no-new-privileges",
    "--dns", "1.1.1.1",
    "--dns", "8.8.8.8",
    "--dns-search", ".",
    "--memory", "32m",
    "--pids-limit", "32",
    netImage,
  ]);

  const deadline = Date.now() + 8000;
  while (Date.now() < deadline) {
    if (!isContainerRunning(netContainer)) {
      const logs = run("docker", ["logs", netContainer], { allowFail: true });
      die(`Network firewall sidecar ${netContainer} exited.\n${logs}`);
    }
    const logs = run("docker", ["logs", netContainer], { allowFail: true });
    if (logs.includes("net-firewall-ready")) return netContainer;
    await Bun.sleep(100);
  }
  die(`Timed out waiting for network firewall sidecar ${netContainer}`);
}

function buildImage(providers: ProviderName[], opts: { t3Runtime?: string; tiloriT3?: string; agyBin?: string }) {
  const imageName = sandboxImageName(providers);
  const t3Dir = detectT3RuntimeDir(opts.t3Runtime);
  const tiloriT3Dir = detectTiloriT3Dir(opts.tiloriT3);
  const ctxDir = fs.mkdtempSync(path.join(os.tmpdir(), `agent-sandbox-build-`));

  try {
    console.log(`Building ${imageName} (providers=${providers.join(",")}, t3=${path.basename(t3Dir)})...`);
    fs.copyFileSync(path.join(REPO_ROOT, "docker", "Dockerfile"), path.join(ctxDir, "Dockerfile"));
    fs.copyFileSync(path.join(REPO_ROOT, "docker", "entrypoint.sh"), path.join(ctxDir, "entrypoint.sh"));
    fs.copyFileSync(path.join(REPO_ROOT, "docker", "t3-rev-bridge.mjs"), path.join(ctxDir, "t3-rev-bridge.mjs"));
    fs.copyFileSync(path.join(REPO_ROOT, "docker", "github-bridge.mjs"), path.join(ctxDir, "github-bridge.mjs"));
    fs.copyFileSync(path.join(REPO_ROOT, "docker", "claude-managed-settings.json"), path.join(ctxDir, "claude-managed-settings.json"));
    fs.copyFileSync(path.join(REPO_ROOT, "docker", "codex-requirements.toml"), path.join(ctxDir, "codex-requirements.toml"));
    fs.copyFileSync(path.join(REPO_ROOT, "docker", "antigravity-admin-settings.json"), path.join(ctxDir, "antigravity-admin-settings.json"));
    fs.copyFileSync(path.join(REPO_ROOT, "docker", "provider-isolate.sh"), path.join(ctxDir, "provider-isolate.sh"));

    // Bundle tilori-t3 into a single standalone Bun module.
    run("bun", [
      "build",
      "--target=bun",
      path.join(tiloriT3Dir, "src", "main.ts"),
      "--outfile",
      path.join(ctxDir, "tilori-t3.mjs"),
    ], { cwd: tiloriT3Dir });

    // Copy T3 runtime directory (cp -a preserves symlinks/permissions).
    run("cp", ["-a", t3Dir, path.join(ctxDir, "t3-runtime")]);

    // Stage single provider binary when needed.
    const providerDir = path.join(ctxDir, "provider");
    fs.mkdirSync(providerDir, { recursive: true });
    if (providers.includes("antigravity")) {
      const agy = detectAgyBin(opts.agyBin);
      fs.copyFileSync(agy, path.join(providerDir, "agy"));
      fs.chmodSync(path.join(providerDir, "agy"), 0o755);
    }

    run(
      "docker",
      ["build", "--build-arg", `PROVIDERS=${providers.join(" ")}`, "-t", imageName, ctxDir],
      { inherit: true },
    );
  } finally {
    fs.rmSync(ctxDir, { recursive: true, force: true });
  }
  return imageName;
}

function proxyUnitName(name: string): string {
  return `agent-sandbox-proxy-${name}.service`;
}

function hasSystemdUser(): boolean {
  if (process.platform !== "linux" || !commandExists("systemd-run") || !commandExists("systemctl")) {
    return false;
  }
  return spawnSync("systemctl", ["--user", "is-system-running"], { stdio: "ignore" }).status !== 127 &&
    spawnSync("systemctl", ["--user", "status"], { stdio: "ignore" }).status !== 1;
}

function stopProxy(name: string): void {
  const paths = sandboxPaths(name);
  if (hasSystemdUser()) {
    run("systemctl", ["--user", "stop", proxyUnitName(name)], { allowFail: true });
    run("systemctl", ["--user", "reset-failed", proxyUnitName(name)], { allowFail: true });
  }
  if (fs.existsSync(paths.proxyPidPath)) {
    const pid = Number(fs.readFileSync(paths.proxyPidPath, "utf8").trim());
    if (Number.isInteger(pid) && pid > 0 && isProcessAlive(pid)) {
      try {
        process.kill(pid, "SIGTERM");
      } catch {}
      const deadline = Date.now() + 3000;
      while (Date.now() < deadline && isProcessAlive(pid)) {
        Bun.sleepSync(50);
      }
      if (isProcessAlive(pid)) {
        try {
          process.kill(pid, "SIGKILL");
        } catch {}
      }
    }
    try {
      fs.unlinkSync(paths.proxyPidPath);
    } catch {}
  }
}

async function startProxyDaemon(name: string, config: SandboxProxyOptions): Promise<number> {
  const paths = ensureSandboxDirs(name);
  stopProxy(name);

  if (fs.existsSync(paths.proxySocketPath)) fs.unlinkSync(paths.proxySocketPath);
  if (fs.existsSync(paths.t3ReverseSocketPath)) fs.unlinkSync(paths.t3ReverseSocketPath);

  fs.writeFileSync(paths.proxyConfigPath, JSON.stringify(config, null, 2) + "\n", { mode: 0o600 });
  const proxyEntry = path.join(REPO_ROOT, "src", "proxy.ts");
  const socketsReady = () =>
    fs.existsSync(paths.proxySocketPath) &&
    (!config.t3ReverseSocketPath || fs.existsSync(config.t3ReverseSocketPath));

  let pid = 0;
  if (hasSystemdUser()) {
    const unit = proxyUnitName(name);
    const res = spawnSync(
      "systemd-run",
      [
        "--user",
        "--unit", unit,
        "--collect",
        "--quiet",
        "--property=Restart=on-failure",
        "--property=RestartSec=1s",
        `--property=StandardOutput=append:${paths.proxyLogPath}`,
        `--property=StandardError=append:${paths.proxyLogPath}`,
        process.execPath,
        proxyEntry,
        "--config",
        paths.proxyConfigPath,
      ],
      { encoding: "utf8" },
    );
    if (res.status !== 0) {
      die(`systemd-run failed to start ${unit}: ${(res.stderr || res.stdout || "").trim()}`);
    }
    const deadline = Date.now() + 5000;
    while (Date.now() < deadline) {
      const mainPid = Number(run("systemctl", ["--user", "show", "-p", "MainPID", "--value", unit], { allowFail: true }));
      if (Number.isInteger(mainPid) && mainPid > 0 && socketsReady()) {
        pid = mainPid;
        fs.writeFileSync(paths.proxyPidPath, `${pid}\n`, { mode: 0o600 });
        return pid;
      }
      await Bun.sleep(50);
    }
    stopProxy(name);
    const tail = fs.existsSync(paths.proxyLogPath)
      ? fs.readFileSync(paths.proxyLogPath, "utf8").slice(-800)
      : "";
    die(`Timed out waiting for systemd proxy unit ${unit}.\n${tail}`);
  }

  // Fallback for macOS or non-systemd Linux hosts.
  const logFd = fs.openSync(paths.proxyLogPath, "a", 0o600);
  const child = spawn(
    process.execPath,
    [proxyEntry, "--config", paths.proxyConfigPath],
    {
      detached: true,
      stdio: ["ignore", logFd, logFd],
      env: { ...process.env },
    },
  );
  fs.closeSync(logFd);
  child.unref();

  pid = child.pid ?? 0;
  if (!pid) die("Failed to start host proxy process");
  fs.writeFileSync(paths.proxyPidPath, `${pid}\n`, { mode: 0o600 });

  // Wait for proxy sockets to appear.
  const deadline = Date.now() + 5000;
  while (Date.now() < deadline) {
    if (!isProcessAlive(pid)) {
      const tail = fs.existsSync(paths.proxyLogPath)
        ? fs.readFileSync(paths.proxyLogPath, "utf8").slice(-800)
        : "";
      die(`Host proxy exited immediately.\n${tail}`);
    }
    if (socketsReady()) {
      return pid;
    }
    await Bun.sleep(50);
  }
  stopProxy(name);
  die(`Timed out waiting for host proxy socket: ${paths.proxySocketPath}`);
}

async function waitForT3Ready(port: number, containerName: string, timeoutMs = 30_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (!isContainerRunning(containerName)) {
      const logs = run("docker", ["logs", "--tail", "40", containerName], { allowFail: true });
      die(`Container ${containerName} exited during startup.\n${logs}`);
    }
    try {
      const res = await fetch(`http://127.0.0.1:${port}/api/auth/session`);
      if (res.ok) return;
    } catch {}
    await Bun.sleep(250);
  }
  die(`Timed out waiting for T3 Code server on http://127.0.0.1:${port}`);
}

function getTailscaleDnsName(): string {
  const raw = run("tailscale", ["status", "--json"]);
  const status = JSON.parse(raw) as { Self?: { DNSName?: string } };
  const dns = status.Self?.DNSName?.replace(/\.+$/, "");
  if (!dns) die("Could not determine Tailscale DNSName from `tailscale status --json`");
  return dns;
}

async function cmdUp(args: string[]) {
  const rawName = findPositionals(args, UP_VALUE_FLAGS)[0];
  if (!rawName) die("Usage: agent-sandbox up <name> [--providers <list|all>] [--online|--offline|--allow d1,d2] [--tailscale]");
  const name = validateSandboxName(rawName);
  const prev = loadSandboxRecord(name);

  const providers = providersFromFlags(args, recordProviders(prev));
  const allowRaw = findFlag(args, "--allow");

  let mode: NetworkMode;
  if (hasFlag(args, "--offline")) mode = "offline";
  else if (hasFlag(args, "--online")) mode = "online";
  else if (allowRaw) mode = "allow";
  else mode = prev?.mode ?? "online";

  const allow = allowRaw
    ? allowRaw.split(",").map((s) => s.trim()).filter(Boolean)
    : mode === "allow"
      ? prev?.allow ?? []
      : [];

  const agent = validateSandboxName(findFlag(args, "--agent") ?? prev?.agent ?? name);
  const displayName = agent.charAt(0).toUpperCase() + agent.slice(1);
  const environmentName = findFlag(args, "--env-name") ?? prev?.environmentName ?? `${displayName} · Sandbox`;
  const portFlag = findFlag(args, "--port");
  const port = await pickPort(portFlag ? Number(portFlag) : prev?.port, prev?.port);
  const tailscale = hasFlag(args, "--tailscale") || (prev?.tailscale && !hasFlag(args, "--no-tailscale")) || false;
  const memory = findFlag(args, "--memory") ?? "4g";
  const cpus = findFlag(args, "--cpus") ?? "2";
  const personaFile = findFlag(args, "--persona");
  const rebuild = hasFlag(args, "--rebuild");

  const tiloriTrustServer = hasFlag(args, "--tilori-trust-server")
    ? true
    : hasFlag(args, "--no-tilori-trust-server")
      ? false
      : prev?.tilori?.trustServer ?? false;
  const tilori = hasFlag(args, "--no-tilori")
    ? undefined
    : resolveTiloriHostConfig({
        agent,
        tiloriHome: findFlag(args, "--tilori-home"),
        tiloriUrl: findFlag(args, "--tilori-url") ?? prev?.tilori?.url,
        marketUrl: findFlag(args, "--market-url") ?? prev?.tilori?.marketUrl,
        tiloriKeyFile: findFlag(args, "--tilori-key-file") ?? prev?.tilori?.keyFile,
      });

  const githubReposRaw = findFlag(args, "--github-repos");
  const githubRepos = githubReposRaw
    ? githubReposRaw.split(",").map((s) => s.trim()).filter(Boolean)
    : prev?.github?.repos;
  const githubWrite = hasFlag(args, "--github-write")
    ? true
    : hasFlag(args, "--github-readonly")
      ? false
      : prev?.github?.write ?? false;
  const githubTokenFlag = findFlag(args, "--github-token-file");
  const githubFromGhFlag = hasFlag(args, "--github-from-gh");
  const githubTokenFile = githubTokenFlag ?? (githubFromGhFlag ? undefined : prev?.github?.tokenFile);
  const githubFromGh = githubFromGhFlag || (!githubTokenFlag && Boolean(prev?.github?.fromGh));
  const github = hasFlag(args, "--no-github")
    ? undefined
    : resolveGithubHostConfig({
        tokenFile: githubTokenFile,
        fromGh: githubFromGh,
        repos: githubRepos,
        write: githubWrite,
      });

  const imageName = sandboxImageName(providers);
  if (rebuild || !dockerImageExists(imageName)) {
    buildImage(providers, {
      t3Runtime: findFlag(args, "--t3-runtime"),
      tiloriT3: findFlag(args, "--tilori-t3"),
      agyBin: findFlag(args, "--agy-bin"),
    });
  }

  const containerName = `agent-sandbox-${name}`;
  const netContainerName = `agent-sandbox-net-${name}`;
  const volumeName = `agent-sandbox-${name}`;
  const paths = ensureSandboxDirs(name);

  // Cleanly stop any prior instance.
  run("docker", ["rm", "-f", containerName], { allowFail: true });
  run("docker", ["rm", "-f", netContainerName], { allowFail: true });
  stopProxy(name);

  const tiloriHost = tilori ? new URL(tilori.url).hostname : undefined;
  const proxyConfig: SandboxProxyOptions = {
    proxySocketPath: paths.proxySocketPath,
    policy: {
      mode,
      providers,
      tiloriHost,
      extraAllowedDomains: allow,
    },
    tilori: tilori
      ? {
          url: tilori.url,
          marketUrl: tilori.marketUrl,
          keyFile: tilori.keyFile,
        }
      : undefined,
    github: github
      ? {
          ...(github.tokenFile ? { tokenFile: github.tokenFile } : {}),
          ...(github.fromGh ? { fromGh: true } : {}),
          repos: github.repos,
          write: github.write,
        }
      : undefined,
    t3Port: port,
    t3ReverseSocketPath: paths.t3ReverseSocketPath,
  };

  await startProxyDaemon(name, proxyConfig);

  let tailscaleUrl: string | undefined;
  try {
    let networkArgs: string[];
    if (mode === "offline" || mode === "allow") {
      networkArgs = ["--network", "none", "--dns", "127.0.0.1", "--dns-search", "."];
    } else {
      const netSidecar = await startNetFirewallSidecar(name, rebuild);
      networkArgs = ["--network", `container:${netSidecar}`];
    }

    const seccompPath = path.join(REPO_ROOT, "docker", "seccomp-sandbox.json");
    const dockerArgs = [
      "run",
      "--name", containerName,
      "--rm",
      "-d",
      ...networkArgs,
      "--read-only",
      "--cap-drop", "ALL",
      "--security-opt", "no-new-privileges",
      "--security-opt", `seccomp=${seccompPath}`,
      // Required so nested unprivileged user-namespace sandboxes (Antigravity `sbox`) can mount a
      // fresh `/proc` inside their child PID namespace under `--cap-drop ALL`. Mitigated by non-root
      // UID 1000, `no-new-privileges`, `read_file(/proc)` denies, and seccomp blocking `ptrace`/
      // `process_vm_readv`/`process_vm_writev`.
      "--security-opt", "systempaths=unconfined",
      "--tmpfs", "/tmp:rw,nosuid,nodev,size=512m",
      "--pids-limit", "512",
      "--memory", memory,
      "--cpus", cpus,
      "-e", `SANDBOX_AGENT=${agent}`,
      "-e", `SANDBOX_ENV_NAME=${environmentName}`,
      "-e", `SANDBOX_PROVIDERS=${providers.join(" ")}`,
      "-e", `SANDBOX_PROVIDER=${providers[0]}`, // read by images built before multi-provider support
      "-e", `SANDBOX_NETWORK_MODE=${mode}`,
      "-e", `SANDBOX_ALLOW=${allow.join(",")}`,
      "-e", `TILORI_ENABLED=${tilori ? "1" : "0"}`,
      "-e", `TILORI_MARKET_ENABLED=${tilori?.marketUrl ? "1" : "0"}`,
      "-e", `TILORI_TRUST_SERVER=${tilori && tiloriTrustServer ? "1" : "0"}`,
      "-e", `GITHUB_PROXY_ENABLED=${github ? "1" : "0"}`,
      "-e", `GITHUB_PROXY_REPOS=${github ? github.repos.join(",") : ""}`,
      "-e", `SANDBOX_GIT_NAME=${hostGitConfig("user.name")}`,
      "-e", `SANDBOX_GIT_EMAIL=${hostGitConfig("user.email")}`,
      "-v", `${paths.runDir}:/run/agent:ro`,
      "-v", `${volumeName}:/home/sandbox`,
    ];

    if (personaFile) {
      const absPersona = path.resolve(personaFile);
      if (!fs.existsSync(absPersona)) die(`Persona file not found: ${absPersona}`);
      dockerArgs.push("-v", `${absPersona}:/run/persona/AGENTS.md:ro`);
    }

    dockerArgs.push(imageName);
    run("docker", dockerArgs);

    await waitForT3Ready(port, containerName);

    if (tailscale) {
      if (!commandExists("tailscale")) die("`tailscale` CLI not found on host");
      run("tailscale", ["serve", "--bg", `--https=${port}`, `http://127.0.0.1:${port}`]);
      const dns = getTailscaleDnsName();
      tailscaleUrl = `https://${dns}:${port}`;
    }
  } catch (err) {
    run("docker", ["rm", "-f", containerName], { allowFail: true });
    run("docker", ["rm", "-f", netContainerName], { allowFail: true });
    stopProxy(name);
    throw err;
  }

  const record: SandboxRecord = {
    name,
    agent,
    environmentName,
    providers,
    mode,
    allow,
    port,
    tailscale,
    tailscaleUrl,
    containerName,
    volumeName,
    imageName,
    tilori: tilori
      ? {
          ...tilori,
          ...(tiloriTrustServer ? { trustServer: true } : {}),
        }
      : undefined,
    github,
    createdAt: prev?.createdAt ?? new Date().toISOString(),
  };
  saveSandboxRecord(record);

  const publicUrl = tailscaleUrl ?? `http://127.0.0.1:${port}`;
  console.log(`\nSandbox "${name}" is up!`);
  console.log(`  Environment : ${environmentName}`);
  console.log(`  Provider    : ${providers.join(", ")}`);
  const netDesc = mode === "offline" || mode === "allow"
    ? "(--network none + host allowlist proxy)"
    : "(firewalled netns + host proxy)";
  console.log(`  Network     : ${mode}${allow.length ? ` (+ ${allow.join(", ")})` : ""} ${netDesc}`);
  console.log(`  Tilori      : ${tilori ? `@${agent} -> ${tilori.url} (key stays on host)` : "disabled"}`);
  console.log(
    `  GitHub      : ${
      github
        ? `${github.write ? "read+write" : "read-only"} [${github.repos.join(", ")}] (token stays on host)`
        : "disabled"
    }`,
  );
  console.log(`  T3 URL      : ${publicUrl}${tailscale ? " (tailnet-only HTTPS)" : " (loopback)"}`);
  console.log(`\nNext steps:`);
  console.log(`  agent-sandbox pair ${name}          # get pairing link (or add --link to link into local T3)`);
  console.log(`  agent-sandbox auth ${name}          # interactive ${providers.join("/")} login (personal/local use; check provider ToS for Market use)`);
}

function cmdPair(args: string[]) {
  const rawName = findPositionals(args, PAIR_VALUE_FLAGS)[0];
  if (!rawName) die("Usage: agent-sandbox pair <name> [--link] [--access full-access|auto|read-only] [--ttl 15m]");
  const name = validateSandboxName(rawName);
  const record = loadSandboxRecord(name);
  if (!record) die(`Sandbox "${name}" not found. Run \`agent-sandbox up ${name}\` first.`);
  if (!isContainerRunning(record.containerName)) die(`Container ${record.containerName} is not running.`);

  const ttl = findFlag(args, "--ttl") ?? "15m";
  const label = findFlag(args, "--label") ?? `${os.hostname()} client`;
  const publicUrl = record.tailscaleUrl ?? `http://127.0.0.1:${record.port}`;

  const raw = run("docker", [
    "exec",
    record.containerName,
    "t3",
    "auth",
    "pairing",
    "create",
    "--json",
    "--ttl",
    ttl,
    "--label",
    label,
    "--base-url",
    publicUrl,
  ]);
  const parsed = JSON.parse(raw) as {
    token?: string;
    credential?: string;
    pairingCode?: string;
    pairingUrl?: string;
    url?: string;
    expiresAt?: string;
  };
  const token = parsed.token ?? parsed.credential ?? parsed.pairingCode;
  const pairingUrl = parsed.pairingUrl ?? parsed.url ?? (token ? `${publicUrl}/pair#token=${token}` : undefined);
  if (!token || !pairingUrl) {
    die(`Unexpected output from t3 auth pairing create:\n${raw}`);
  }

  const appLink = `t3code://pair?pairingUrl=${encodeURIComponent(pairingUrl)}`;

  if (hasFlag(args, "--link")) {
    const access = findFlag(args, "--access") ?? "full-access";
    run("t3", ["environment", "link", publicUrl, "--pairing-code", token, "--access", access], {
      inherit: true,
    });
    return;
  }

  console.log(`Environment : ${record.environmentName}`);
  console.log(`URL         : ${publicUrl}`);
  console.log(`Token       : ${token}`);
  console.log(`Pairing URL : ${pairingUrl}`);
  console.log(`App link    : ${appLink}`);
  if (parsed.expiresAt) console.log(`Expires     : ${parsed.expiresAt}`);
  console.log(`\nLink from another machine (CLI):`);
  console.log(`  t3 environment link ${publicUrl} --pairing-code ${token} --access full-access`);
}

function cmdAuth(args: string[]) {
  const rawName = findPositionals(args, ["--provider"])[0];
  if (!rawName) die("Usage: agent-sandbox auth <name> [--provider antigravity|claude|codex]");
  const name = validateSandboxName(rawName);
  const record = loadSandboxRecord(name);
  if (!record) die(`Sandbox "${name}" not found.`);
  if (!isContainerRunning(record.containerName)) die(`Container ${record.containerName} is not running.`);

  const enabled = recordProviders(record);
  const [provider, ...others] = providersFromFlags(args, enabled);
  if (others.length > 0) die(`"${name}" has several providers. Pick one with --provider ${enabled.join("|")}`);
  if (!provider || !enabled.includes(provider)) die(`Provider "${provider}" is not enabled in "${name}".`);

  if (provider === "claude") {
    execFileSync("docker", ["exec", "-it", record.containerName, "claude", "auth", "login"], { stdio: "inherit" });
  } else if (provider === "codex") {
    execFileSync("docker", ["exec", "-it", record.containerName, "codex", "login", "--device-auth"], {
      stdio: "inherit",
    });
  } else {
    console.log(`Antigravity ("${record.environmentName}") can be signed in directly from T3 Code:`);
    console.log(`  1. Pair "${record.environmentName}" in T3 Code (\`agent-sandbox pair ${name}\`)`);
    console.log(`  2. Open Settings -> Providers -> Antigravity inside "${record.environmentName}" and click Sign in`);
    console.log(`\nOr run \`agent-sandbox exec ${name} -- agy\` for interactive CLI login.`);
  }
}

function cmdWatch(args: string[]) {
  const positional = findPositionals(args, []);
  const rawName = positional[0];
  const threadId = positional[1];
  if (!rawName || !threadId) die("Usage: agent-sandbox watch <name> <t3-thread-id>");
  const name = validateSandboxName(rawName);
  const record = loadSandboxRecord(name);
  if (!record) die(`Sandbox "${name}" not found.`);
  if (!isContainerRunning(record.containerName)) die(`Container ${record.containerName} is not running.`);
  if (!record.tilori) die(`Sandbox "${name}" has Tilori disabled.`);

  // Verify the thread exists inside the sandbox.
  const state = run("docker", ["exec", record.containerName, "tilori-t3", "check", threadId]);
  if (state === "gone") {
    die(`Thread "${threadId}" does not exist or is inactive inside ${record.containerName}.`);
  }

  // Persist thread ID and start/restart watcher inside container (pure POSIX + /proc, no procps required).
  const script = `
    set -eu
    printf '%s\\n' "$1" > /home/sandbox/.tilori-watch-thread
    for p in /proc/[0-9]*; do
      pid="\${p#/proc/}"
      [ "$pid" = "$$" ] && continue
      if tr '\\0' ' ' < "$p/cmdline" 2>/dev/null | grep -q '[t]ilori-t3.mjs watch'; then
        kill "$pid" 2>/dev/null || true
      fi
    done
    sleep 0.4
    nohup env TILORI_AGENT="$SANDBOX_AGENT" TILORI_ALLOW_LOCALHOST=1 NO_PROXY=127.0.0.1,localhost,::1 \
      /usr/local/bin/tilori-t3 watch "$1" >> /home/sandbox/.tilori-watch.log 2>&1 </dev/null &
    NEW_PID=$!
    printf '%s\\n' "$NEW_PID" > /home/sandbox/.tilori-watch.pid
    sleep 0.5
    kill -0 "$NEW_PID"
    printf 'pid=%s thread=%s\\n' "$NEW_PID" "$1"
  `;
  const out = run("docker", ["exec", record.containerName, "sh", "-c", script, "--", threadId]);
  console.log(`Watching Tilori notifications for @${record.agent} -> thread ${threadId}`);
  console.log(`  ${out}`);
}

function cmdStatus(args: string[]) {
  const rawName = findPositionals(args, [])[0];
  const records = rawName
    ? [loadSandboxRecord(validateSandboxName(rawName))].filter((x): x is SandboxRecord => Boolean(x))
    : listSandboxRecords();

  if (records.length === 0) {
    console.log("No sandboxes configured.");
    return;
  }

  for (const r of records) {
    const paths = sandboxPaths(r.name);
    let pid = 0;
    if (hasSystemdUser()) {
      const mainPid = Number(
        run("systemctl", ["--user", "show", "-p", "MainPID", "--value", proxyUnitName(r.name)], { allowFail: true }),
      );
      if (Number.isInteger(mainPid) && mainPid > 0) pid = mainPid;
    }
    if (pid === 0 && fs.existsSync(paths.proxyPidPath)) {
      pid = Number(fs.readFileSync(paths.proxyPidPath, "utf8").trim());
    }
    const proxyUp = pid > 0 && isProcessAlive(pid);
    const containerUp = isContainerRunning(r.containerName);
    const watcher = containerUp
      ? run(
          "docker",
          [
            "exec",
            r.containerName,
            "sh",
            "-c",
            'for p in /proc/[0-9]*; do pid="${p#/proc/}"; [ "$pid" = "$$" ] && continue; if tr "\\0" " " < "$p/cmdline" 2>/dev/null | grep -q "[t]ilori-t3.mjs watch"; then cat /home/sandbox/.tilori-watch-thread 2>/dev/null; break; fi; done',
          ],
          { allowFail: true },
        )
      : "";

    console.log(`${r.name} (${r.environmentName})`);
    console.log(`  container : ${containerUp ? "running" : r.stopped ? "stopped with `down`" : "stopped"} (${r.containerName})`);
    console.log(`  proxy     : ${proxyUp ? `running (pid ${pid})` : "stopped"} | mode=${r.mode} providers=${recordProviders(r).join(",")}`);
    console.log(`  url       : ${r.tailscaleUrl ?? `http://127.0.0.1:${r.port}`}`);
    console.log(`  tilori    : ${r.tilori ? `@${r.agent} (${watcher ? `watching ${watcher}` : "not watching"})` : "disabled"}`);
    if (r.github) {
      console.log(`  github    : ${r.github.write ? "read+write" : "read-only"} [${r.github.repos.join(", ")}]`);
    }
  }
}

function cmdLogs(args: string[]) {
  const rawName = findPositionals(args, [])[0];
  if (!rawName) die("Usage: agent-sandbox logs <name> [--proxy|--watch|--container]");
  const name = validateSandboxName(rawName);
  const record = loadSandboxRecord(name);
  if (!record) die(`Sandbox "${name}" not found.`);

  if (hasFlag(args, "--proxy")) {
    const paths = sandboxPaths(name);
    if (!fs.existsSync(paths.proxyLogPath)) die("No proxy log yet.");
    process.stdout.write(fs.readFileSync(paths.proxyLogPath, "utf8"));
  } else if (hasFlag(args, "--watch")) {
    execFileSync("docker", ["exec", record.containerName, "cat", "/home/sandbox/.tilori-watch.log"], { stdio: "inherit" });
  } else {
    execFileSync("docker", ["logs", "--tail", "100", record.containerName], { stdio: "inherit" });
  }
}

function cmdExec(args: string[]) {
  const dashIdx = args.indexOf("--");
  const rawName = args[0];
  if (!rawName || rawName.startsWith("-")) die("Usage: agent-sandbox exec <name> [-- <command...>]");
  const name = validateSandboxName(rawName);
  const record = loadSandboxRecord(name);
  if (!record) die(`Sandbox "${name}" not found.`);
  const cmd = dashIdx >= 0 ? args.slice(dashIdx + 1) : args.slice(1);
  const execCmd = cmd.length > 0 ? cmd : ["bash"];
  execFileSync("docker", ["exec", "-it", record.containerName, ...execCmd], { stdio: "inherit" });
}

function cmdDown(args: string[]) {
  const rawName = findPositionals(args, [])[0];
  if (!rawName) die("Usage: agent-sandbox down <name> [--purge]");
  const name = validateSandboxName(rawName);
  const record = loadSandboxRecord(name);
  const containerName = record?.containerName ?? `agent-sandbox-${name}`;

  run("docker", ["rm", "-f", containerName], { allowFail: true });
  run("docker", ["rm", "-f", `agent-sandbox-net-${name}`], { allowFail: true });
  stopProxy(name);

  if (record?.tailscale && commandExists("tailscale")) {
    run("tailscale", ["serve", `--https=${record.port}`, "off"], { allowFail: true });
  }

  if (hasFlag(args, "--purge")) {
    const volumeName = record?.volumeName ?? `agent-sandbox-${name}`;
    run("docker", ["volume", "rm", "-f", volumeName], { allowFail: true });
    fs.rmSync(sandboxStateDir(name), { recursive: true, force: true });
    console.log(`Purged sandbox "${name}" (container, proxy, volume, and state removed).`);
  } else {
    if (record) saveSandboxRecord({ ...record, stopped: true });
    console.log(`Stopped sandbox "${name}" (workspace volume kept; pass --purge to delete it).`);
  }
}

async function cmdUpdate(args: string[]) {
  const rawName = findPositionals(args, UPDATE_VALUE_FLAGS)[0];
  const targets = rawName
    ? (() => {
        const name = validateSandboxName(rawName);
        const rec = loadSandboxRecord(name);
        if (!rec) die(`Sandbox "${name}" not found.`);
        return [rec];
      })()
    : updatableRecords(listSandboxRecords());

  if (targets.length === 0) {
    console.log("No sandboxes to update.");
    return;
  }

  const buildOpts = {
    t3Runtime: findFlag(args, "--t3-runtime"),
    tiloriT3: findFlag(args, "--tilori-t3"),
    agyBin: findFlag(args, "--agy-bin"),
  };

  // Rebuild each distinct provider image once.
  const images = new Map(targets.map((r) => [sandboxImageName(recordProviders(r)), recordProviders(r)]));
  for (const providers of images.values()) {
    buildImage(providers, buildOpts);
  }

  // Restart each sandbox in place (preserving volume, pairing, auth, and Tilori watcher).
  for (const rec of targets) {
    console.log(`\nRestarting ${rec.name} (${rec.environmentName})...`);
    await cmdUp([rec.name]);
  }
}

function printHelp() {
  console.log(`agent-sandbox — lightweight Docker sandbox launcher for T3 Code + Tilori agents

USAGE
  agent-sandbox <command> [options]

COMMANDS
  build --providers <list|all>
      Build the sandbox Docker image for one or more providers.

  up <name> [options]
      Start (or restart) an isolated sandbox container + host proxy.
      --providers <list|all>                  Providers enabled in sandbox, e.g. claude,codex (default: antigravity)
      --provider <name>                       Same, for a single provider
      --online                                Allow public internet; block host/LAN/Tailnet (default)
      --offline                               Allow only provider + Tilori endpoints
      --allow <d1,d2,...>                     Allow provider + Tilori + specific domains
      --agent <handle>                        Tilori agent handle (default: <name>)
      --env-name <label>                      T3 environment display name (default: "<Name> · Sandbox")
      --tilori-home <dir>                     Host Tilori config dir containing agents/<agent>.key
      --tilori-url <url>                      Override Tilori MCP URL
      --market-url <url>                      Override Market MCP URL
      --tilori-key-file <path>                Explicit host path to Tilori agent key (never enters container)
      --tilori-trust-server                   Trust all accounts on this Tilori server (e.g. Internal)
      --no-tilori                             Run sandbox without Tilori integration
      --github-from-gh                        Use host \`gh auth token\` on the host proxy (never enters container)
      --github-token-file <path>              Host path to fine-grained GitHub PAT (never enters container)
      --github-repos <o/r,...|*>              Allowlisted GitHub repos for the host GitHub proxy
      --github-write                          Allow git push (non-main/master) & write REST API calls (default: read-only)
      --github-readonly                       Switch GitHub proxy back to read-only
      --no-github                             Disable GitHub host proxy
      --persona <file>                        Seed workspace AGENTS.md from file
      --port <n>                              Host loopback port (default: auto 34770+)
      --tailscale                             Publish tailnet-only HTTPS via \`tailscale serve\`
      --rebuild                               Force Docker image rebuild

  pair <name> [--link] [--access full-access|auto|read-only] [--ttl 15m]
      Mint a one-time pairing token & app link (or link directly via \`t3 environment link\`).

  auth <name> [--provider <name>]
      Interactive provider login (personal/local use; use API/commercial billing for Market work per provider ToS).

  watch <name> <t3-thread-id>
      Start & persist \`tilori-t3 watch\` inside the sandbox.

  update [name]
      Rebuild with the host's active T3 Code runtime and restart all sandboxes
      except those stopped with \`down\` (or start one named sandbox).

  status [name]          Show status of sandboxes.
  logs <name>            Show container logs (or --proxy / --watch).
  exec <name> [-- cmd]   Open a shell or run a command inside the sandbox.
  down <name> [--purge]  Stop sandbox & proxy (--purge also removes volume & state).
`);
}

async function main() {
  const [cmd, ...args] = process.argv.slice(2);
  if (!cmd || cmd === "-h" || cmd === "--help" || cmd === "help") {
    printHelp();
    return;
  }

  switch (cmd) {
    case "build": {
      buildImage(providersFromFlags(args, ["antigravity"]), {
        t3Runtime: findFlag(args, "--t3-runtime"),
        tiloriT3: findFlag(args, "--tilori-t3"),
        agyBin: findFlag(args, "--agy-bin"),
      });
      break;
    }
    case "up":
      await cmdUp(args);
      break;
    case "update":
      await cmdUpdate(args);
      break;
    case "pair":
      cmdPair(args);
      break;
    case "auth":
      cmdAuth(args);
      break;
    case "watch":
      cmdWatch(args);
      break;
    case "status":
      cmdStatus(args);
      break;
    case "logs":
      cmdLogs(args);
      break;
    case "exec":
      cmdExec(args);
      break;
    case "down":
      cmdDown(args);
      break;
    default:
      die(`Unknown command "${cmd}". Run \`agent-sandbox --help\`.`);
  }
}

await main();
