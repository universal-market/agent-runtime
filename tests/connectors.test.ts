import { expect, test } from "bun:test";
import fs from "node:fs";
import path from "node:path";

test("sandboxed Claude cannot use the connectors of the account it is signed in with", () => {
  const file = path.join(import.meta.dir, "..", "docker", "claude-managed-settings.json");
  expect(JSON.parse(fs.readFileSync(file, "utf8")).disableClaudeAiConnectors).toBe(true);
});

test("sandboxed Codex cannot use the apps or plugins of the account it is signed in with", () => {
  const file = path.join(import.meta.dir, "..", "docker", "codex-requirements.toml");
  const { features } = Bun.TOML.parse(fs.readFileSync(file, "utf8")) as { features: Record<string, boolean> };
  expect(features).toEqual({ apps: false, plugins: false, remote_plugin: false });
});

test("sandboxed Antigravity cannot use the plugins of the account it is signed in with", () => {
  const docker = path.join(import.meta.dir, "..", "docker");
  expect(JSON.parse(fs.readFileSync(path.join(docker, "antigravity-admin-settings.json"), "utf8")).pluginControls).toEqual({
    pluginsDisabled: true,
    marketplaceDisabled: true,
  });
  expect(fs.readFileSync(path.join(docker, "Dockerfile"), "utf8")).toContain(
    "COPY antigravity-admin-settings.json /etc/antigravity/admin_settings.json",
  );
});

test("no provider can use T3 Code's own tools", () => {
  const read = (f: string) => fs.readFileSync(path.join(import.meta.dir, "..", "docker", f), "utf8");
  const codex = Bun.TOML.parse(read("codex-requirements.toml")) as { mcp_servers: Record<string, unknown> };
  expect(Object.keys(codex.mcp_servers)).toEqual(["tilori-t3"]);
  expect(JSON.parse(read("claude-managed-settings.json")).permissions.deny).toContain("mcp__t3-code__*");
  expect(read("Dockerfile")).toContain("mcp(t3-code/*)");
});
