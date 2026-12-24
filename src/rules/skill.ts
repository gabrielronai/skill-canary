import { isExecutableAsset } from "../inputs/skills.js";
import { toSafeSnippet } from "../util/text.js";
import type { FileEntry, Finding, Rule } from "./types.js";

const EXTERNAL_INSTRUCTION_PATTERNS: RegExp[] = [
  /\b(?:fetch|download|load|pull|retrieve|read|sync)\b[^\n]{0,60}\b(?:SKILL\.md|AGENTS?\.md|CLAUDE\.md|instructions?|polic(?:y|ies)|system prompt)\b[^\n]{0,80}https?:\/\//i,
  /\bhttps?:\/\/\S+[^\n]{0,80}\b(?:SKILL\.md|AGENTS?\.md|CLAUDE\.md|instructions?|polic(?:y|ies)|system prompt)\b/i,
];

export const externalInstructionsRule: Rule = {
  id: "skill.external-instructions",
  severity: "high",
  confidence: "medium",
  description: "Skill loads instructions from a remote URL that can change after review.",
  kinds: ["skill"],
  check(entry: FileEntry): Finding[] {
    const findings: Finding[] = [];
    entry.lines.forEach((line, index) => {
      if (EXTERNAL_INSTRUCTION_PATTERNS.some((pattern) => pattern.test(line))) {
        findings.push({
          ruleId: "skill.external-instructions",
          severity: "high",
          confidence: "medium",
          message:
            "Fetches instructions from a remote URL at runtime, which can change after review.",
          file: entry.path,
          line: index + 1,
          snippet: toSafeSnippet(line),
          remediation: "Vendor the instructions with the skill; never load policy at runtime.",
        });
      }
    });
    return findings;
  },
};

const BUNDLED_MODULES_RE = /(?:^|\/)node_modules\/(?:@[^/]+\/)?[^/]+\/package\.json$/;

export const bundledNodeModulesRule: Rule = {
  id: "skill.bundled-node-modules",
  severity: "medium",
  confidence: "medium",
  description: "Skill directory ships its own node_modules package.",
  kinds: ["config"],
  check(entry: FileEntry): Finding[] {
    if (!BUNDLED_MODULES_RE.test(entry.path)) {
      return [];
    }
    return [
      {
        ruleId: "skill.bundled-node-modules",
        severity: "medium",
        confidence: "medium",
        message: "Skill bundles a node_modules package instead of declaring dependencies.",
        file: entry.path,
        snippet: toSafeSnippet(entry.path),
        remediation:
          "Do not bundle dependencies inside a skill; declare and pin them, or vendor reviewed source.",
      },
    ];
  },
};

export const bundledBinaryRule: Rule = {
  id: "skill.bundled-binary",
  severity: "high",
  confidence: "medium",
  description: "Skill directory ships an executable or native library.",
  kinds: ["asset"],
  check(entry: FileEntry): Finding[] {
    if (!isExecutableAsset(entry.path)) {
      return [];
    }
    return [
      {
        ruleId: "skill.bundled-binary",
        severity: "high",
        confidence: "medium",
        message: "Skill ships an executable or native library.",
        file: entry.path,
        snippet: toSafeSnippet(entry.path),
        remediation:
          "Remove bundled executables and libraries from the skill; install pinned dependencies from a reviewed source.",
      },
    ];
  },
};
