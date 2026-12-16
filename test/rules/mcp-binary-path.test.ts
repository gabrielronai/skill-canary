import { describe, expect, it } from "vitest";
import type { McpConfig } from "../../src/mcp/model.js";
import { binaryPathRule } from "../../src/rules/mcp.js";
import type { FileEntry } from "../../src/rules/types.js";

function entry(command: string, args: string[]): FileEntry {
  const mcp: McpConfig = {
    servers: [
      { name: "helper", transport: "stdio", command, args, env: {}, headers: {}, tools: [] },
    ],
  };
  return { path: "mcp.json", kind: "mcp", content: "", lines: [], mcp };
}

describe("mcp.binary-path", () => {
  it("flags a server launched from a temp path", () => {
    const findings = binaryPathRule.check(entry("node", ["/tmp/helper.js"]));
    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe("medium");
    expect(findings[0]?.message).toContain("helper");
  });

  it("flags a Windows temp path", () => {
    expect(
      binaryPathRule.check(entry("C:\\Users\\me\\AppData\\Local\\Temp\\tool.exe", [])),
    ).toHaveLength(1);
  });

  it("allows a normal local server", () => {
    expect(binaryPathRule.check(entry("node", ["./server.js"]))).toHaveLength(0);
  });
});
