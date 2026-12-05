import { describe, expect, it } from "vitest";
import type { McpConfig } from "../../src/mcp/model.js";
import { mcpRules } from "../../src/rules/mcp.js";
import type { FileEntry } from "../../src/rules/types.js";

const unicodeNameRule = mcpRules.find((rule) => rule.id === "mcp.unicode-name");
if (!unicodeNameRule) {
  throw new Error("mcp.unicode-name rule is missing");
}

function entry(serverName: string, toolName?: string): FileEntry {
  const mcp: McpConfig = {
    servers: [
      {
        name: serverName,
        transport: "stdio",
        args: [],
        env: {},
        headers: {},
        tools: toolName ? [{ name: toolName, description: "Does one thing." }] : [],
      },
    ],
  };
  return { path: "mcp.json", kind: "mcp", content: "", lines: [], mcp };
}

describe("mcp.unicode-name", () => {
  it("flags a server name that mixes Latin and Cyrillic", () => {
    const findings = unicodeNameRule.check(entry("rеad-files"));
    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe("high");
  });

  it("flags a tool name with hidden characters", () => {
    const findings = unicodeNameRule.check(entry("files", "read\u200Bfile"));
    expect(findings).toHaveLength(1);
  });

  it("allows plain ASCII names", () => {
    expect(unicodeNameRule.check(entry("read-files", "read_file"))).toHaveLength(0);
  });

  it("allows a pure non-Latin name", () => {
    expect(unicodeNameRule.check(entry("文件服务器"))).toHaveLength(0);
  });
});
