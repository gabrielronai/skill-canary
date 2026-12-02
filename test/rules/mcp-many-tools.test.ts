import { describe, expect, it } from "vitest";
import type { McpConfig } from "../../src/mcp/model.js";
import { mcpRules } from "../../src/rules/mcp.js";
import type { FileEntry } from "../../src/rules/types.js";

const manyToolsRule = mcpRules.find((rule) => rule.id === "mcp.many-tools");
if (!manyToolsRule) {
  throw new Error("mcp.many-tools rule is missing");
}

function entry(toolCount: number): FileEntry {
  const mcp: McpConfig = {
    servers: [
      {
        name: "catalog",
        transport: "stdio",
        args: [],
        env: {},
        headers: {},
        tools: Array.from({ length: toolCount }, (_, index) => ({
          name: `tool_${index + 1}`,
          description: "Does one thing.",
        })),
      },
    ],
  };
  return { path: "mcp.json", kind: "mcp", content: "", lines: [], mcp };
}

describe("mcp.many-tools", () => {
  it("flags a server with an excessive tool count", () => {
    const findings = manyToolsRule.check(entry(51));
    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe("medium");
  });

  it("allows a focused tool list", () => {
    expect(manyToolsRule.check(entry(10))).toHaveLength(0);
  });
});
