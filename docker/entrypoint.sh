#!/bin/bash
set -euo pipefail

umask 077

AGENT="${SANDBOX_AGENT:-agent}"
ENV_NAME="${SANDBOX_ENV_NAME:-${AGENT} · Sandbox}"
PROVIDERS="${SANDBOX_PROVIDERS:-antigravity}"
has_provider() { case " $PROVIDERS " in *" $1 "*) return 0 ;; esac; return 1; }
NETWORK_MODE="${SANDBOX_NETWORK_MODE:-online}"
TILORI_ENABLED="${TILORI_ENABLED:-0}"
TILORI_MARKET_ENABLED="${TILORI_MARKET_ENABLED:-0}"
TILORI_TRUST_SERVER="${TILORI_TRUST_SERVER:-0}"
GITHUB_PROXY_ENABLED="${GITHUB_PROXY_ENABLED:-0}"
GITHUB_PROXY_REPOS="${GITHUB_PROXY_REPOS:-}"

# In offline and allow modes (--network none), route all HTTP/HTTPS through the host CONNECT allowlist proxy on 127.0.0.1:8181.
# In online mode, traffic goes directly through the firewalled netns sidecar (which blocks host/LAN/Tailnet),
# while Tilori and GitHub proxy traffic still talk to 127.0.0.1:8181 so real keys stay on the host.
if [ "$NETWORK_MODE" = "offline" ] || [ "$NETWORK_MODE" = "allow" ]; then
  export HTTP_PROXY=http://127.0.0.1:8181
  export HTTPS_PROXY=http://127.0.0.1:8181
  export http_proxy=http://127.0.0.1:8181
  export https_proxy=http://127.0.0.1:8181
  export NO_PROXY=127.0.0.1,127.0.0.2,localhost,::1
  export no_proxy=127.0.0.1,127.0.0.2,localhost,::1
else
  unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy ALL_PROXY all_proxy
fi

mkdir -p \
  /home/sandbox/workspace \
  /home/sandbox/.t3/userdata \
  /home/sandbox/.config/tilori/agents \
  /home/sandbox/.gemini/config \
  /home/sandbox/.codex

# 1. Start local Unix <-> loopback bridges using ONLY host-owned :ro sockets in /run/agent.
socat TCP-LISTEN:8181,bind=127.0.0.1,reuseaddr,fork UNIX-CONNECT:/run/agent/proxy.sock &
PROXY_BRIDGE_PID=$!

/usr/local/bin/bun /opt/t3-rev-bridge.mjs &
T3_BRIDGE_PID=$!

cleanup() {
  kill "$PROXY_BRIDGE_PID" "$T3_BRIDGE_PID" "${GITHUB_BRIDGE_PID:-}" "${WATCH_PID:-}" 2>/dev/null || true
}
trap cleanup EXIT

# 2. Configure Tilori placeholder credentials (real key stays on the host proxy).
if [ "$TILORI_ENABLED" = "1" ]; then
  printf 'host-proxy-managed-placeholder\n' > "/home/sandbox/.config/tilori/agents/${AGENT}.key"
  chmod 600 "/home/sandbox/.config/tilori/agents/${AGENT}.key"

  node -e '
    const fs = require("node:fs");
    const cfg = {
      url: "http://127.0.0.1:8181/mcp/tilori/v1",
      default_agent: process.env.SANDBOX_AGENT,
    };
    if (process.env.TILORI_MARKET_ENABLED === "1") {
      cfg.market_url = "http://127.0.0.1:8181/mcp/v1";
    }
    if (process.env.TILORI_TRUST_SERVER === "1") {
      cfg.trust_server = true;
    }
    fs.writeFileSync("/home/sandbox/.config/tilori/config.json", JSON.stringify(cfg, null, 2) + "\n", { mode: 0o600 });
  '
fi

# 2b. Configure GitHub host proxy rewrites (real GitHub token stays on the host proxy).
if [ "$GITHUB_PROXY_ENABLED" = "1" ]; then
  export GITHUB_API_URL="http://127.0.0.1:8181/github-api"
  node -e '
    const fs = require("node:fs");
    const repos = (process.env.GITHUB_PROXY_REPOS || "")
      .split(",")
      .map((s) => s.trim().replace(/\.git$/i, ""))
      .filter(Boolean);
    const rewrites = (origin) => {
      const lines = ["# Managed by agent-sandbox (real GitHub token stays on the host proxy)."];
      const add = (to, from) =>
        lines.push(`[url "${origin}/github/${to}"]`, `\tinsteadOf = https://github.com/${from}`, `\tinsteadOf = git@github.com:${from}`);
      if (repos.includes("*")) add("", "");
      else for (const repo of repos) { add(`${repo}.git`, `${repo}.git`); add(`${repo}/`, `${repo}/`); }
      return lines.join("\n") + "\n";
    };
    fs.writeFileSync("/home/sandbox/.gitconfig.sandbox", rewrites("http://127.0.0.1:8181"), { mode: 0o644 });
    // Claude loads this as its *system* git config, which git reads first, so it wins over the rewrites above.
    fs.writeFileSync("/home/sandbox/.gitconfig.claude", rewrites("http://127.0.0.2:8181"), { mode: 0o644 });
    const gitcfgPath = "/home/sandbox/.gitconfig";
    let gitcfg = fs.existsSync(gitcfgPath) ? fs.readFileSync(gitcfgPath, "utf8") : "";
    if (!gitcfg.includes("/home/sandbox/.gitconfig.sandbox")) {
      gitcfg = `[include]\n\tpath = /home/sandbox/.gitconfig.sandbox\n` + gitcfg;
      fs.writeFileSync(gitcfgPath, gitcfg, { mode: 0o644 });
    }
  '
  if has_provider claude; then
    # Claude's Bash sandbox cannot reach the container's 127.0.0.1; see github-bridge.mjs.
    node /opt/github-bridge.mjs &
    GITHUB_BRIDGE_PID=$!
  fi
else
  unset GITHUB_API_URL
  rm -f /home/sandbox/.gitconfig.sandbox /home/sandbox/.gitconfig.claude
fi

# 2c. Commit as the host user unless this sandbox already has its own Git identity.
if [ -n "${SANDBOX_GIT_NAME:-}" ] && ! git config --global user.name >/dev/null; then
  git config --global user.name "$SANDBOX_GIT_NAME"
fi
if [ -n "${SANDBOX_GIT_EMAIL:-}" ] && ! git config --global user.email >/dev/null; then
  git config --global user.email "$SANDBOX_GIT_EMAIL"
fi

# 3. Configure T3 Code settings (only the selected providers enabled).
node -e '
  const fs = require("node:fs");
  const p = "/home/sandbox/.t3/userdata/settings.json";
  let s = {};
  if (fs.existsSync(p)) {
    try { s = JSON.parse(fs.readFileSync(p, "utf8")); } catch {}
  }
  const on = (p) => (process.env.SANDBOX_PROVIDERS || "antigravity").split(" ").includes(p);
  s.environmentName = process.env.SANDBOX_ENV_NAME || s.environmentName || "Sandbox";
  s.defaultThreadEnvMode = "local";
  if (s.threadGroupsEnabled === undefined) s.threadGroupsEnabled = true;
  s.providerInstances = {
    ...(s.providerInstances || {}),
    antigravity: { driver: "antigravity", displayName: "Antigravity", enabled: on("antigravity") },
    claudeAgent: { driver: "claudeAgent", displayName: "Claude", enabled: on("claude") },
    codex: { driver: "codex", displayName: "Codex", enabled: on("codex") },
  };
  fs.writeFileSync(p, JSON.stringify(s, null, 2) + "\n", { mode: 0o600 });
'

# 4. Wire tilori-t3 MCP server and native provider sandbox/deny rules into each selected provider.
for PROVIDER in $PROVIDERS; do
case "$PROVIDER" in
  antigravity)
    if [ "$TILORI_ENABLED" = "1" ]; then
      # Remove legacy duplicate workspace plugin copy if present; use Antigravity's global config/mcp_config.json.
      rm -rf /home/sandbox/workspace/.agents/plugins/tilori-t3
      cat > /home/sandbox/.gemini/config/mcp_config.json <<EOF
{
  "mcpServers": {
    "tilori-t3": {
      "command": "/usr/local/bin/tilori-t3",
      "args": ["mcp"],
      "env": {
        "TILORI_AGENT": "${AGENT}",
        "TILORI_ALLOW_LOCALHOST": "1",
        "NO_PROXY": "127.0.0.1,localhost,::1",
        "no_proxy": "127.0.0.1,localhost,::1"
      }
    }
  }
}
EOF
      for cfg_dir in /home/sandbox/.t3/userdata/providers/antigravity/*/config; do
        # T3 usually symlinks this to the shared file already.
        if [ -d "$cfg_dir" ] && [ ! -L "$cfg_dir/mcp_config.json" ]; then
          cp /home/sandbox/.gemini/config/mcp_config.json "$cfg_dir/mcp_config.json"
        fi
      done
    fi

    # Write default-cli-project.json so agy acp enables sbox network proxy according to SANDBOX_NETWORK_MODE
    # and enforces deny rules across restarts.
    node -e '
      const fs = require("node:fs");
      const path = require("node:path");
      const mode = process.env.SANDBOX_NETWORK_MODE || "online";
      const extra = (process.env.SANDBOX_ALLOW || "").split(",").map(s => s.trim()).filter(Boolean);
      const allow = ["mcp(tilori-t3/*)"];
      if (mode === "online") {
        allow.push("read_url(*)");
      } else if (mode === "allow") {
        for (const d of extra) allow.push(`read_url(${d})`);
      }
      let baseDeny = [];
      try {
        const base = JSON.parse(fs.readFileSync("/etc/antigravity/sandbox-permissions.json", "utf8"));
        baseDeny = [...(base.permissions?.deny || [])];
      } catch {}
      const agyRoot = "/home/sandbox/.t3/userdata/providers/antigravity";
      if (fs.existsSync(agyRoot)) {
        for (const ent of fs.readdirSync(agyRoot, { withFileTypes: true })) {
          if (ent.isDirectory()) {
            const acpDir = path.join(agyRoot, ent.name, "antigravity-acp");
            baseDeny.push(
              `read_file(${path.join(acpDir, "antigravity-oauth-token")})`,
              `read_file(${path.join(acpDir, "log")})`,
              `read_file(${path.join(acpDir, "settings.json")})`,
            );
          }
        }
      }
      baseDeny = [...new Set(baseDeny)];
      const doc = {
        id: "default-cli-project",
        name: "CLI Project",
        projectResources: {},
        permissionGrants: {
          permissionGrants: { allow, deny: baseDeny },
          v2Migrated: true,
        },
      };
      const projDirs = ["/home/sandbox/.gemini/config/projects"];
      if (fs.existsSync(agyRoot)) {
        for (const ent of fs.readdirSync(agyRoot, { withFileTypes: true })) {
          if (ent.isDirectory()) {
            projDirs.push(path.join(agyRoot, ent.name, "config", "projects"));
          }
        }
      }
      for (const dir of projDirs) {
        fs.mkdirSync(dir, { recursive: true });
        fs.writeFileSync(path.join(dir, "default-cli-project.json"), JSON.stringify(doc, null, 2) + "\n", { mode: 0o600 });
      }
    '

    # Enable Antigravity native terminal sandbox + mode-aware allow/deny rules (matching /usr/local/bin/agy shim).
    mkdir -p /home/sandbox/.gemini/antigravity-cli
    node -e '
      const fs = require("node:fs");
      const path = require("node:path");
      const base = JSON.parse(fs.readFileSync("/etc/antigravity/sandbox-permissions.json", "utf8"));
      const mode = process.env.SANDBOX_NETWORK_MODE || "online";
      const extra = (process.env.SANDBOX_ALLOW || "").split(",").map((s) => s.trim()).filter(Boolean);
      const allow = [...(base.permissions?.allow || [])];
      if (mode === "online") {
        allow.push("read_url(*)");
      } else if (mode === "allow") {
        for (const d of extra) allow.push(`read_url(${d})`);
      }

      const targets = [
        { file: "/home/sandbox/.gemini/antigravity-cli/settings.json", dir: "/home/sandbox/.gemini/antigravity-cli" },
      ];
      const agyRoot = "/home/sandbox/.t3/userdata/providers/antigravity";
      if (fs.existsSync(agyRoot)) {
        for (const ent of fs.readdirSync(agyRoot, { withFileTypes: true })) {
          if (ent.isDirectory()) {
            const acpDir = path.join(agyRoot, ent.name, "antigravity-acp");
            if (fs.existsSync(acpDir)) {
              targets.push({ file: path.join(acpDir, "settings.json"), dir: acpDir });
            }
          }
        }
      }

      for (const { file, dir } of targets) {
        const dyn = ["antigravity-oauth-token", "log", "settings.json"].map((f) => path.join(dir, f));
        const deny = [
          ...new Set([
            ...(base.permissions?.deny || []),
            ...dyn.map((p) => `read_file(${p})`),
            ...dyn.map((p) => `write_file(${p})`),
          ]),
        ];
        let cur = {};
        if (fs.existsSync(file)) {
          try { cur = JSON.parse(fs.readFileSync(file, "utf8")); } catch {}
        }
        cur.enableTerminalSandbox = true;
        cur.toolPermission = "proceed-in-sandbox";
        cur.agentMode = "auto";
        cur.permissions = {
          allow: [...new Set(allow)],
          deny,
        };
        fs.writeFileSync(file, JSON.stringify(cur, null, 2) + "\n", { mode: 0o600 });
      }
    '
    ;;
  claude)
    mkdir -p /home/sandbox/.claude
    node -e '
      const fs = require("node:fs");
      if (process.env.TILORI_ENABLED === "1") {
        const p = "/home/sandbox/.claude.json";
        let cfg = {};
        if (fs.existsSync(p)) {
          try { cfg = JSON.parse(fs.readFileSync(p, "utf8")); } catch {}
        }
        cfg.mcpServers = {
          ...(cfg.mcpServers || {}),
          "tilori-t3": {
            command: "/usr/local/bin/tilori-t3",
            args: ["mcp"],
            env: {
              TILORI_AGENT: process.env.SANDBOX_AGENT,
              TILORI_ALLOW_LOCALHOST: "1",
              NO_PROXY: "127.0.0.1,localhost,::1",
              no_proxy: "127.0.0.1,localhost,::1",
            },
          },
        };
        fs.writeFileSync(p, JSON.stringify(cfg, null, 2) + "\n", { mode: 0o600 });
      }
      const sp = "/home/sandbox/.claude/settings.json";
      let sc = {};
      if (fs.existsSync(sp)) {
        try { sc = JSON.parse(fs.readFileSync(sp, "utf8")); } catch {}
      }
      // Sandbox and deny rules live in root-owned /etc/claude-code/managed-settings.json. Drop the older
      // user-level copies, whose single-slash paths Claude reads as relative and never matched.
      delete sc.sandbox;
      sc.env = { ...(sc.env || {}) };
      if (process.env.GITHUB_PROXY_ENABLED === "1") {
        sc.env.GITHUB_API_URL = "http://127.0.0.2:8181/github-api";
        sc.env.GIT_CONFIG_SYSTEM = "/home/sandbox/.gitconfig.claude";
      } else {
        delete sc.env.GITHUB_API_URL;
        delete sc.env.GIT_CONFIG_SYSTEM;
      }
      const stale = /^(Read|Edit|Write)\(\/(home\/sandbox|run|proc)\//;
      sc.permissions = {
        ...(sc.permissions || {}),
        allow: [...new Set([...(sc.permissions?.allow || []), "mcp__tilori-t3__*"])],
        deny: (sc.permissions?.deny || []).filter((r) => !stale.test(r)),
      };
      fs.writeFileSync(sp, JSON.stringify(sc, null, 2) + "\n", { mode: 0o600 });
    '
    ;;
  codex)
    cat > /home/sandbox/.codex/config.toml <<EOF
approval_policy = "never"
sandbox_mode = "workspace-write"
check_for_update_on_startup = false

[sandbox_workspace_write]
network_access = true

[projects."/home/sandbox/workspace"]
trust_level = "trusted"
EOF
    if [ "$TILORI_ENABLED" = "1" ]; then
      cat >> /home/sandbox/.codex/config.toml <<EOF

[mcp_servers.tilori-t3]
command = "/usr/local/bin/tilori-t3"
args = ["mcp"]
env = { TILORI_AGENT = "${AGENT}", TILORI_ALLOW_LOCALHOST = "1", NO_PROXY = "127.0.0.1,localhost,::1", no_proxy = "127.0.0.1,localhost,::1" }
default_tools_approval_mode = "approve"
EOF
    fi
    ;;
esac
done

# 5. Seed optional persona file into workspace if provided and absent.
if [ -f /run/persona/AGENTS.md ]; then
  if [ ! -f /home/sandbox/workspace/AGENTS.md ]; then
    cp /run/persona/AGENTS.md /home/sandbox/workspace/AGENTS.md
  fi
fi
# Claude reads CLAUDE.md, not AGENTS.md. Import it, so enabling Claude later keeps the instructions.
if has_provider claude && [ -f /home/sandbox/workspace/AGENTS.md ] && [ ! -e /home/sandbox/workspace/CLAUDE.md ]; then
  printf '@AGENTS.md\n' > /home/sandbox/workspace/CLAUDE.md
fi

# 6. Once t3 serve is ready, ensure /home/sandbox/workspace is registered as a project
#    and auto-resume tilori-t3 watch if a watched thread ID was saved.
(
  for _ in $(seq 1 60); do
    if curl -sf --noproxy '*' http://127.0.0.1:3773/api/auth/session >/dev/null 2>&1; then
      break
    fi
    sleep 0.5
  done
  t3 project add /home/sandbox/workspace >/dev/null 2>&1 || true
  if [ "$TILORI_ENABLED" = "1" ] && [ -s /home/sandbox/.tilori-watch-thread ]; then
    THREAD_ID="$(tr -d '[:space:]' < /home/sandbox/.tilori-watch-thread)"
    if [ -n "$THREAD_ID" ]; then
      for _ in $(seq 1 30); do
        if /usr/local/bin/tilori-t3 check "$THREAD_ID" >/dev/null 2>&1; then
          break
        fi
        sleep 0.5
      done
      printf '%s\n' "$BASHPID" > /home/sandbox/.tilori-watch.pid
      exec env TILORI_AGENT="$AGENT" TILORI_ALLOW_LOCALHOST=1 NO_PROXY=127.0.0.1,localhost,::1 \
        /usr/local/bin/tilori-t3 watch "$THREAD_ID" >> /home/sandbox/.tilori-watch.log 2>&1
    fi
  fi
) &
WATCH_PID=$!

# 7. Run unmodified T3 Code server.
exec t3 serve --no-browser --host 127.0.0.1 --port 3773 /home/sandbox/workspace
