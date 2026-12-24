import { afterAll, beforeAll, expect, test } from "bun:test";
import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";

const docker = path.join(import.meta.dir, "..", "docker");
const dir = fs.mkdtempSync(path.join(os.tmpdir(), "github-bridge-"));
const socket = path.join(dir, "proxy.sock");
const port = 20000 + Math.floor(Math.random() * 20000);
const seen: string[] = [];
let upstream: http.Server;
let bridge: ChildProcess;

/** Sends a raw request target so the client cannot normalize it first. */
function raw(target: string, body = ""): Promise<string> {
  return new Promise((resolve, reject) => {
    const s = net.connect(port, "127.0.0.2", () => {
      s.write(`POST ${target} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: ${body.length}\r\n\r\n${body}`);
    });
    let out = "";
    s.on("data", (d) => (out += d));
    s.on("close", () => resolve(out));
    s.on("error", reject);
  });
}

beforeAll(async () => {
  upstream = http.createServer((req, res) => {
    seen.push(req.url!);
    let n = 0;
    req.on("data", (d) => (n += d.length));
    req.on("end", () => res.end(`got ${n}`));
  });
  await new Promise<void>((r) => upstream.listen(socket, r));
  bridge = spawn("node", [path.join(docker, "github-bridge.mjs")], {
    env: { ...process.env, AGENT_PROXY_SOCKET: socket, GITHUB_BRIDGE_PORT: String(port) },
    stdio: "inherit",
  });
  for (let i = 0; i < 50; i++) {
    if (await raw("/ready").then(() => true, () => false)) return;
    await Bun.sleep(50);
  }
  throw new Error("bridge did not start");
});

afterAll(() => {
  bridge?.kill();
  upstream?.close();
  fs.rmSync(dir, { recursive: true, force: true });
});

test("bridge forwards GitHub routes with bodies and queries", async () => {
  expect(await raw("/github/o/r.git/git-upload-pack?x=1", "a".repeat(5000))).toContain("got 5000");
  expect(await raw("/github-api/repos/o/r")).toContain("200 OK");
  expect(seen).toEqual(["/github/o/r.git/git-upload-pack?x=1", "/github-api/repos/o/r"]);
});

test("bridge refuses every other proxy route, including traversal", async () => {
  seen.length = 0;
  for (const t of [
    "/mcp/tilori/v1", "/mcp/v1", "/api/v1/attachments/x", "/github", "/githubx/",
    "/github/../mcp/v1", "/github/%2e%2e/mcp/v1", "/github/..%2fmcp/v1", "/github/x%2f..%2f..%2fmcp/v1",
    "/github/..\\mcp/v1", "//github/mcp/v1", "http://127.0.0.1:8181/mcp/v1", "@evil/github/x",
  ]) {
    expect(`${t} ${(await raw(t)).split("\r\n")[0]}`).toMatch(/ 40[03] /);
  }
  expect(seen).toEqual([]);
});

test("Claude managed settings use absolute (//) paths and forbid unsandboxed commands", () => {
  const s = JSON.parse(fs.readFileSync(path.join(docker, "claude-managed-settings.json"), "utf8"));
  expect(s.sandbox.enabled).toBe(true);
  expect(s.sandbox.failIfUnavailable).toBe(true);
  expect(s.sandbox.allowUnsandboxedCommands).toBe(false);
  for (const rule of s.permissions.deny.filter((r: string) => r.includes("("))) {
    expect(rule).toMatch(/^(Read|Edit)\(\/\/(home\/sandbox|run)\//);
  }
});
