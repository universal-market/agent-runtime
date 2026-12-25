import { expect, test } from "bun:test";
import fs from "node:fs";
import path from "node:path";
import { parseProviderList, recordProviders, sandboxImageName, updatableRecords } from "../src/config.ts";
import { buildAllowedDomains } from "../src/policy.ts";

const docker = path.join(import.meta.dir, "..", "docker");
const read = (f: string) => fs.readFileSync(path.join(docker, f), "utf8");

test("provider lists are deduplicated, ordered and validated", () => {
  expect(parseProviderList("codex, Claude,codex")).toEqual(["claude", "codex"]);
  expect(parseProviderList("all")).toEqual(["antigravity", "claude", "codex"]);
  expect(sandboxImageName(parseProviderList("codex"))).toBe("agent-sandbox-codex:latest");
  for (const bad of ["", ",", "gemini", "claude,nope", "all,claude"]) expect(() => parseProviderList(bad)).toThrow();
});

test("records written before multi-provider support still load", () => {
  expect(recordProviders({ provider: "codex" })).toEqual(["codex"]);
  expect(recordProviders({ provider: "codex", providers: ["claude", "codex"] })).toEqual(["claude", "codex"]);
  expect(recordProviders(null)).toEqual(["antigravity"]);
});

test("restricted networks allow exactly the enabled providers", () => {
  const d = buildAllowedDomains({ mode: "offline", providers: ["claude", "codex"], extraAllowedDomains: [] });
  expect(d).toContain("api.anthropic.com");
  expect(d).toContain("api.openai.com");
  expect(d).not.toContain("googleapis.com");
});

test("every provider hides T3 secrets and all providers' logins", () => {
  const rules = {
    claude: JSON.parse(read("claude-managed-settings.json")).permissions.deny.join("\n"),
    codex: read("codex-requirements.toml"),
    antigravity: read("Dockerfile"),
  };
  const form = {
    claude: (p: string) => `Read(/${p}`,
    codex: (p: string) => `"${p}`,
    antigravity: (p: string) => `read_file(${p}`,
  };
  const home = "/home/sandbox";
  for (const p of [".t3", ".gemini", ".claude", ".claude.json", ".codex", ".config"]) {
    for (const k of ["claude", "codex", "antigravity"] as const) {
      expect(`${k} ${p} ${rules[k].includes(form[k](`${home}/${p}`))}`).toBe(`${k} ${p} true`);
    }
  }
});

test("every provider CLI is installed behind provider-isolate", () => {
  const dockerfile = read("Dockerfile");
  for (const p of ["antigravity", "claude", "codex"]) expect(dockerfile).toContain(`exec provider-isolate ${p} `);
});

test("a bare update skips sandboxes stopped with down", () => {
  expect(updatableRecords([{ name: "a" }, { name: "b", stopped: true }, { name: "c", stopped: false }]).map((r) => r.name)).toEqual(["a", "c"]);
});

test("Claude gets the workspace instructions even when it is enabled later", () => {
  const seed = read("entrypoint.sh").match(/if has_provider claude && \[ -f \/home\/sandbox\/workspace\/AGENTS\.md[\s\S]*?\nfi\n/)![0];
  const dir = fs.mkdtempSync(path.join(process.env.TMPDIR ?? "/tmp", "seed-"));
  const run = (claude: boolean) =>
    Bun.spawnSync(["sh", "-eu", "-c", `has_provider() { ${claude}; }\n` + seed.replaceAll("/home/sandbox/workspace", dir)]).exitCode;
  const claudeMd = path.join(dir, "CLAUDE.md");
  try {
    expect(run(true)).toBe(0);
    expect(fs.existsSync(claudeMd)).toBe(false); // no instructions to import
    fs.writeFileSync(path.join(dir, "AGENTS.md"), "hello");
    expect(run(false)).toBe(0);
    expect(fs.existsSync(claudeMd)).toBe(false);
    expect(run(true)).toBe(0);
    expect(fs.readFileSync(claudeMd, "utf8")).toBe("@AGENTS.md\n");
    fs.writeFileSync(claudeMd, "custom");
    expect(run(true)).toBe(0);
    expect(fs.readFileSync(claudeMd, "utf8")).toBe("custom");
  } finally {
    fs.rmSync(dir, { recursive: true });
  }
});

test("the host Git identity is a default, not an override", () => {
  const seed = read("entrypoint.sh").match(/if \[ -n "\$\{SANDBOX_GIT_NAME[\s\S]*?SANDBOX_GIT_EMAIL"\nfi\n/)![0];
  const dir = fs.mkdtempSync(path.join(process.env.TMPDIR ?? "/tmp", "git-"));
  const start = (name: string, email: string) => {
    const env = { ...process.env, GIT_CONFIG_GLOBAL: path.join(dir, "config"), SANDBOX_GIT_NAME: name, SANDBOX_GIT_EMAIL: email };
    expect(Bun.spawnSync(["bash", "-euo", "pipefail", "-c", seed], { env }).exitCode).toBe(0);
    const get = (key: string) => Bun.spawnSync(["git", "config", "--global", key], { env }).stdout.toString().trim();
    return [get("user.name"), get("user.email")];
  };
  try {
    expect(start("", "")).toEqual(["", ""]);
    expect(start("Host User", "host@example.com")).toEqual(["Host User", "host@example.com"]);
    expect(start("Other", "other@example.com")).toEqual(["Host User", "host@example.com"]);
  } finally {
    fs.rmSync(dir, { recursive: true });
  }
});
