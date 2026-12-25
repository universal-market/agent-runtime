FROM node:22-bookworm-slim

# Space-separated: antigravity claude codex
ARG PROVIDERS=antigravity

RUN apt-get update && apt-get install -y --no-install-recommends \
    bubblewrap \
    ca-certificates \
    curl \
    git \
    gh \
    jq \
    python3 \
    ripgrep \
    socat \
    tini \
    unzip \
  && rm -rf /var/lib/apt/lists/*

# Install Bun runtime into /usr/local/bin/bun
RUN curl -fsSL https://bun.sh/install | BUN_INSTALL=/usr/local bash \
  && bun --version

# Rename built-in UID 1000 user to "sandbox"
RUN usermod -l sandbox -d /home/sandbox -m node \
  && groupmod -n sandbox node

# Install ONLY the selected provider CLIs (before copying T3 runtime so T3 updates stay cached)
COPY provider/ /tmp/provider/
RUN set -e; for PROVIDER in $PROVIDERS; do case "$PROVIDER" in \
      antigravity) \
        test -x /tmp/provider/agy || { echo "Missing staged agy binary for antigravity" >&2; exit 1; }; \
        mkdir -p /usr/local/lib/agent-sandbox /etc/antigravity; \
        mv /tmp/provider/agy /usr/local/lib/agent-sandbox/agy-bin; \
        chmod +x /usr/local/lib/agent-sandbox/agy-bin; \
        node -e '\
          const fs = require("node:fs"); \
          const writeProtected = [ \
            "/home/sandbox/.t3", \
            "/home/sandbox/.gemini", \
            "/home/sandbox/.claude", \
            "/home/sandbox/.claude.json", \
            "/home/sandbox/.codex", \
            "/home/sandbox/.config", \
            "/home/sandbox/.bashrc", \
            "/home/sandbox/.profile", \
            "/home/sandbox/.gitconfig.sandbox", \
            "/home/sandbox/.tilori-watch-thread", \
            "/home/sandbox/.tilori-watch.pid", \
            "/home/sandbox/workspace/.agents", \
            "/run", \
          ]; \
          const deny = [ \
            "read_file(/home/sandbox/.t3/userdata/secrets)", \
            "read_file(/home/sandbox/.t3/userdata/statev2.sqlite)", \
            "read_file(/home/sandbox/.t3/userdata/statev2.sqlite-wal)", \
            "read_file(/home/sandbox/.t3/userdata/statev2.sqlite-shm)", \
            "read_file(/home/sandbox/.t3/userdata/settings.json)", \
            "read_file(/home/sandbox/.t3/userdata/logs)", \
            "read_file(/home/sandbox/.gemini)", \
            "read_file(/home/sandbox/.claude)", \
            "read_file(/home/sandbox/.claude.json)", \
            "read_file(/home/sandbox/.codex)", \
            "read_file(/home/sandbox/.config)", \
            "read_file(/home/sandbox/.tilori-watch-thread)", \
            "read_file(/home/sandbox/.tilori-watch.pid)", \
            "read_file(/home/sandbox/.tilori-watch.log)", \
            "read_file(/run)", \
            ...writeProtected.map((p) => `write_file(${p})`), \
            "mcp(t3-code/*)", \
          ]; \
          const cfg = { \
            enableTerminalSandbox: true, \
            toolPermission: "proceed-in-sandbox", \
            agentMode: "auto", \
            permissions: { \
              allow: [ \
                "mcp(tilori-t3/*)", \
                "mcp(tilori-t3_tilori-t3/*)", \
              ], \
              deny, \
            }, \
          }; \
          fs.writeFileSync("/etc/antigravity/sandbox-permissions.json", JSON.stringify(cfg, null, 2) + "\n", { mode: 0o644 }); \
        '; \
        printf '%s\n' \
          '#!/bin/sh' \
          'if [ "$1" = "acp" ]; then' \
          '  node -e '\''const fs=require("node:fs"),path=require("node:path");const a=process.argv.slice(1);const gi=a.indexOf("--gemini-dir");const ai=a.indexOf("--app-data-dir");if(gi>=0&&a[gi+1]){const d=path.join(a[gi+1],ai>=0&&a[ai+1]?a[ai+1]:"antigravity-acp");const sp=path.join(d,"settings.json");const base=JSON.parse(fs.readFileSync("/etc/antigravity/sandbox-permissions.json","utf8"));const mode=process.env.SANDBOX_NETWORK_MODE||"online";const extra=(process.env.SANDBOX_ALLOW||"").split(",").map(s=>s.trim()).filter(Boolean);const allow=[...(base.permissions?.allow||[])];if(mode==="online")allow.push("read_url(*)");else if(mode==="allow")for(const x of extra)allow.push(`read_url(${x})`);const dyn=["antigravity-oauth-token","log","settings.json"].map(f=>path.join(d,f));const deny=[...new Set([...(base.permissions?.deny||[]),...dyn.map(p=>`read_file(${p})`),...dyn.map(p=>`write_file(${p})`)])];let cur={};if(fs.existsSync(sp)){try{cur=JSON.parse(fs.readFileSync(sp,"utf8"))}catch{}}fs.mkdirSync(d,{recursive:true});cur.enableTerminalSandbox=base.enableTerminalSandbox;cur.toolPermission=base.toolPermission;cur.agentMode=base.agentMode;cur.permissions={allow:[...new Set(allow)],deny};fs.writeFileSync(sp,JSON.stringify(cur,null,2)+"\n",{mode:0o600});}'\'' "$@"' \
          'fi' \
          'exec provider-isolate antigravity /usr/local/lib/agent-sandbox/agy-bin "$@"' \
          > /usr/local/bin/agy; \
        chmod +x /usr/local/bin/agy; \
        ;; \
      claude) \
        npm install -g @anthropic-ai/claude-code; \
        bin="$(readlink -f /usr/local/bin/claude)"; rm /usr/local/bin/claude; \
        printf '#!/bin/sh\nexec provider-isolate claude %s "$@"\n' "$bin" > /usr/local/bin/claude; \
        chmod 755 /usr/local/bin/claude; \
        ;; \
      codex) \
        npm install -g @openai/codex; \
        bin="$(readlink -f /usr/local/bin/codex)"; rm /usr/local/bin/codex; \
        printf '#!/bin/sh\nexec provider-isolate codex %s "$@"\n' "$bin" > /usr/local/bin/codex; \
        chmod 755 /usr/local/bin/codex; \
        ;; \
      *) \
        echo "Unsupported PROVIDER: $PROVIDER" >&2; exit 1; \
        ;; \
    esac; done \
  && rm -rf /tmp/provider

# Copy staged T3 Code runtime + bundled tilori-t3 (near the end for fast cached updates)
COPY t3-runtime /opt/t3
COPY tilori-t3.mjs /opt/tilori-t3/tilori-t3.mjs
RUN ln -sf /opt/t3/t3 /usr/local/bin/t3 \
  && printf '#!/bin/sh\nexec /usr/local/bin/bun /opt/tilori-t3/tilori-t3.mjs "$@"\n' > /usr/local/bin/tilori-t3 \
  && chmod +x /usr/local/bin/tilori-t3

COPY entrypoint.sh /opt/entrypoint.sh
COPY provider-isolate.sh /usr/local/bin/provider-isolate
COPY t3-rev-bridge.mjs /opt/t3-rev-bridge.mjs
COPY github-bridge.mjs /opt/github-bridge.mjs
# Root-owned on the --read-only rootfs, so agents cannot loosen them. Each provider reads only its own file.
COPY claude-managed-settings.json /etc/claude-code/managed-settings.json
COPY codex-requirements.toml /etc/codex/requirements.toml
COPY antigravity-admin-settings.json /etc/antigravity/admin_settings.json
RUN chmod 755 /etc/claude-code /etc/codex /etc/antigravity \
  && chmod 644 /etc/claude-code/managed-settings.json /etc/codex/requirements.toml /etc/antigravity/admin_settings.json
RUN chmod 755 /opt/entrypoint.sh /usr/local/bin/provider-isolate

# Install immutable root-owned T3 managed policy (lives on --read-only rootfs)
RUN mkdir -p /etc/t3code \
  && node -e '\
    const fs = require("node:fs"); \
    const on = (p) => (process.env.PROVIDERS || "antigravity").split(" ").includes(p); \
    const policy = { \
      schemaVersion: 1, \
      organization: "agent-sandbox", \
      settings: { \
        linkedEnvironmentsEnabled: { value: false, locked: true }, \
        guestSharingEnabled: { value: false, locked: true }, \
        enableAgentBrowserAccess: { value: false, locked: true }, \
        enableAgentDeviceAccess: { value: false, locked: true }, \
        enableDeviceSupport: { value: false, locked: true }, \
        enablePreviewTunnel: { value: false, locked: true }, \
        workflowsEnabled: { value: false, locked: true }, \
        defaultRuntimeMode: { value: "auto", locked: true }, \
        defaultThreadEnvMode: { value: "local", locked: true }, \
        providerInstances: { \
          locked: true, \
          value: { \
            antigravity: { driver: "antigravity", displayName: "Antigravity", enabled: on("antigravity") }, \
            claudeAgent: { driver: "claudeAgent", displayName: "Claude", enabled: on("claude") }, \
            codex: { driver: "codex", displayName: "Codex", enabled: on("codex") }, \
          }, \
        }, \
      }, \
    }; \
    fs.writeFileSync("/etc/t3code/policy.json", JSON.stringify(policy, null, 2) + "\n", { mode: 0o644 }); \
  ' \
  && /usr/local/bin/t3 policy check /etc/t3code/policy.json

USER sandbox
WORKDIR /home/sandbox/workspace

ENV HOME=/home/sandbox \
    PATH=/opt/t3:/usr/local/bin:/usr/bin:/bin \
    NO_PROXY=127.0.0.1,127.0.0.2,localhost,::1 \
    no_proxy=127.0.0.1,127.0.0.2,localhost,::1 \
    TILORI_ALLOW_LOCALHOST=1

ENTRYPOINT ["/usr/bin/tini", "--", "/opt/entrypoint.sh"]
