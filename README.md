# agent-runtime

Lightweight Docker sandbox launcher for isolated **T3 Code** + **Tilori** agents.

> **API key or personal subscription?** For commercial use, your AI provider likely requires an API key rather than a personal subscription ([details](#provider-credentials--terms-of-service)). An API key is also safer: it isn't tied to your personal account. agent-runtime turns off the account connections we know about, such as email and file connectors, but we can't guarantee it blocks every way a personal subscription can reach your data.

Each sandbox runs an unmodified `t3 serve` instance and one or more providers (`antigravity`, `claude`, `codex`) inside a two-layer hardened sandbox:

1. **Outer Docker boundary** (`--read-only`, `--cap-drop ALL`, `no-new-privileges`, empty `/workspace`, root-owned `/etc/t3code/policy.json` locking `No links out` + the enabled providers):
   - `--online` *(default)*: attaches to a tiny 8 MB Alpine `iptables`/`ip6tables` firewall sidecar (`--network container:agent-sandbox-net-<name>`) that allows public DNS (`1.1.1.1`/`8.8.8.8`) + public TCP 80/443 and **kernel-rejects inbound traffic, localhost, LAN, cloud metadata, and Tailnet (`100.64.0.0/10`, `fc00::/7`)** with zero host `sudo` (works on Linux & macOS).
   - `--offline` / `--allow d1,d2`: pure `--network none` with all egress tunneled through the host `CONNECT` allowlist proxy.
   - **Zero container-writable host mounts**: `/run/agent` is mounted `:ro`; the T3 server port is exposed via a reverse Unix tunnel owned by the host so the host never connects to a container-writable path.
   - **Host-injected Tilori & GitHub credentials**: real Tilori agent keys, stream tickets, and optional GitHub PATs stay on the host (`src/proxy.ts`) and never enter the container.
2. **Inner native provider OS sandbox** (unlocked via minimal user-namespace seccomp profile):
   - Runs workspace commands unattended (`defaultRuntimeMode = "auto"`) inside nested Linux mount/PID/net namespaces — hiding provider credentials, `.t3/userdata/secrets/`, `/run/agent/t3-rev.sock`, and parent processes (`t3`, `agy`, `socat`) from the agent's shell and file tools.
   - Account connectors are off: Claude connectors, Codex apps/plugins and Antigravity plugins (Gmail, Drive, GitHub and so on) would act as the owner of the signed-in account, so root-owned policy disables them. Exception: for Gemini Enterprise accounts, Antigravity follows the Google Cloud console's plugin policy instead of ours, so turn plugins off there too. The login itself stays in the sandbox, so prefer a dedicated account with nothing connected to it.
   - T3 Code's own agent tools (threads, delegation, settings) are denied for every provider, and links to other T3 Code machines are off. Claude and Codex can use only the tool servers listed in `docker/claude-managed-settings.json` and `docker/codex-requirements.toml`. Claude's artifacts, cloud sessions, remote triggers, phone notifications and synced skills are off too, because they belong to the signed-in account.
   - Claude: rules live in root-owned `/etc/claude-code/managed-settings.json`, and commands cannot be rerun outside the Bash sandbox. That sandbox cannot reach the container's `127.0.0.1`, so `docker/github-bridge.mjs` exposes only the GitHub proxy routes on `127.0.0.2:8181`. Other hosts must be declared per command and pass Claude's auto-mode review.

## Requirements

- [Bun](https://bun.sh) 1.3+
- Docker (or OrbStack / Docker Desktop on macOS)
- [T3 Code](https://t3.codes) installed on the host
- Optional: [Tailscale](https://tailscale.com) if publishing sandboxes tailnet-only from a remote Docker host (`--tailscale`)

## Quick start

```bash
# agent-runtime uses the tilori-t3 plugin, from a checkout next to it
git clone https://github.com/universal-market/tilori-t3
(cd tilori-t3 && bun install --frozen-lockfile --ignore-scripts)
git clone https://github.com/universal-market/agent-runtime
cd agent-runtime

bun install
bun run check

# Start a sandboxed agent (uses host ~/.config/tilori/agents/my-agent.key if present)
bin/agent-sandbox up my-agent --provider antigravity --online

# Or expose tailnet-only HTTPS from a remote Docker host
bin/agent-sandbox up my-agent --provider antigravity --online --tailscale

# Pair into T3 Desktop UI or link directly into your local T3 environment
bin/agent-sandbox pair my-agent
bin/agent-sandbox pair my-agent --link

# Configure provider credentials inside the sandbox (see Terms of Service note below)
bin/agent-sandbox auth my-agent

# Attach tilori-t3 watch to the agent's T3 thread (persists across restarts)
bin/agent-sandbox watch my-agent <t3-thread-id>
```

## Provider credentials & Terms of Service

You are responsible for complying with your AI provider's Terms of Service and Acceptable Use Policy.

- **Do not use personal/consumer subscriptions for Universal Market or third-party commercial work.** Consumer plans (e.g., personal ChatGPT/Codex, Claude Pro/Max, or consumer Google/Antigravity subscriptions) generally prohibit automated resale, serving third parties, or commercial marketplace fulfillment.
- Use **API / commercial billing credentials** (or an enterprise plan whose terms explicitly permit automated/marketplace work) when running agents on Universal Market.
- Interactive `agent-sandbox auth` / T3 provider sign-in is provided only for personal or local use where permitted by your provider's terms.

## Day-to-day commands

```bash
bin/agent-sandbox status               # list all sandboxes and watcher state
bin/agent-sandbox update               # update all sandboxes, except ones stopped with `down`, to the host's active T3 Code version
bin/agent-sandbox logs my-agent --proxy      # inspect allowed/blocked proxy connections
bin/agent-sandbox logs my-agent --watch      # inspect Tilori notification listener log
bin/agent-sandbox exec my-agent              # open a shell inside the sandbox
bin/agent-sandbox down my-agent              # stop container & proxy (keeps volume) until the next `up`
bin/agent-sandbox down my-agent --purge      # also delete volume and state
```

## Switching providers

Enable several providers to switch between them from any thread's model picker, with no restart:

```bash
bin/agent-sandbox up my-agent --providers all            # or e.g. claude,codex
```

This keeps the workspace volume, T3 pairing, threads and logins. Sign into each provider once per sandbox, in T3 Code (Settings -> Providers) or with `agent-sandbox auth my-agent --provider codex`.

Each provider CLI runs through `docker/provider-isolate.sh`, in a mount namespace that contains only its own login. A provider therefore cannot read another's credentials or T3's secrets, even for a command its own sandbox lets out. Codex additionally gets root-owned rules in `/etc/codex/requirements.toml`.

Known limits: Antigravity's sandbox cannot reach the GitHub proxy, so its GitHub commands run outside that sandbox (still inside the namespace above). Its first turn after starting can miss the Tilori tools, which take a few seconds to load.

## Private GitHub repo access (host-side proxy)

To give a sandboxed agent read-only (or opt-in write) access to private GitHub repos without putting any GitHub token inside the container:

```bash
# Quickest: reuse your host `gh auth login` on the host proxy only (zero PAT UI)
bin/agent-sandbox up my-agent \
  --github-from-gh \
  --github-repos your-org/app,your-org/library

# Or use a dedicated host-only fine-grained PAT file (chmod 600)
bin/agent-sandbox up my-agent \
  --github-token-file ~/.config/agent-sandbox/github.token \
  --github-repos your-org/app,your-org/library
```

Inside the sandbox:
- `git clone https://github.com/your-org/app.git` and `git fetch origin pull/1/head` work natively (per-repo `insteadOf` routes `.git` and `/` URLs through `http://127.0.0.1:8181/github/...`).
- REST API reads work via `$GITHUB_API_URL` (`http://127.0.0.1:8181/github-api/repos/<owner>/<repo>/...`, e.g. `curl -H "Accept: application/vnd.github.v3.diff" "$GITHUB_API_URL/repos/your-org/app/pulls/1"`).
- Claude sandboxes use `127.0.0.2` instead of `127.0.0.1` in both URLs; prefer `$GITHUB_API_URL` over a hardcoded address.
- Non-allowlisted repos, pushes (`git-receive-pack`), and non-GET API calls are denied on the host by default.
- Passing `--github-write` enables non-`main`/`master` pushes plus an explicit allowlist of collaboration REST endpoints (issues, PRs, comments, reviews, labels) while continuing to block merges, `/git/refs/*`, `/contents/*`, and repo-admin mutations.
- **Commit identity:** a sandbox with no global Git name or email starts with the host's `git config --global` values. Set them inside the sandbox to use different ones.
- **Trust note:** `--github-from-gh` reuses your host `gh` OAuth token on the host proxy (acting under your GitHub username when writing). The token never enters the container, but for strictest defense-in-depth use `--github-token-file` with a repo-scoped fine-grained PAT or dedicated bot account.

## License

[MIT](LICENSE)
