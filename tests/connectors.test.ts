import { expect, test } from "bun:test";
import fs from "node:fs";
import path from "node:path";

test("sandboxed Claude cannot use the connectors of the account it is signed in with", () => {
  const file = path.join(import.meta.dir, "..", "docker", "claude-managed-settings.json");
  expect(JSON.parse(fs.readFileSync(file, "utf8")).disableClaudeAiConnectors).toBe(true);
});
