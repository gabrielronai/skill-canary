import { agentRules } from "./agent.js";
import {
  destructiveRule,
  downloadRunRule,
  dynamicContextRule,
  dynamicExecRule,
  encodedShellRule,
  gitHookWriteRule,
  hiddenLoaderRule,
  minerRule,
  persistenceRule,
  reverseShellRule,
  runOnInstallRule,
  securityDisableRule,
  sshBackdoorRule,
} from "./execution.js";
import { exfiltrationRules } from "./exfiltration.js";
import { hookRule } from "./hooks.js";
import { hygieneRules } from "./hygiene.js";
import { injectionRules } from "./injection.js";
import { mcpRules } from "./mcp.js";
import { obfuscationRules } from "./obfuscation.js";
import { skillPermissionsRule } from "./permissions.js";
import {
  clipboardKeychainRule,
  credentialStoreRule,
  envDumpRule,
  hardcodedSecretRule,
  secretAccessRule,
  walletAccessRule,
} from "./secretAccess.js";
import { bundledBinaryRule, bundledNodeModulesRule, externalInstructionsRule } from "./skill.js";
import { applyInlineSuppressions } from "./suppress.js";
import type { FileEntry, Finding, Rule } from "./types.js";

/** Every rule the scanner knows about, in reporting order. */
export const ALL_RULES: Rule[] = [
  ...injectionRules,
  ...obfuscationRules,
  secretAccessRule,
  hardcodedSecretRule,
  envDumpRule,
  walletAccessRule,
  credentialStoreRule,
  clipboardKeychainRule,
  ...executionRules(),
  ...exfiltrationRules,
  hookRule,
  ...agentRules,
  skillPermissionsRule,
  externalInstructionsRule,
  bundledNodeModulesRule,
  bundledBinaryRule,
  ...hygieneRules,
  ...mcpRules,
];

function executionRules(): Rule[] {
  return [
    destructiveRule,
    downloadRunRule,
    encodedShellRule,
    dynamicExecRule,
    reverseShellRule,
    securityDisableRule,
    sshBackdoorRule,
    persistenceRule,
    gitHookWriteRule,
    dynamicContextRule,
    runOnInstallRule,
    hiddenLoaderRule,
    minerRule,
  ];
}

export const ALL_RULE_IDS: string[] = ALL_RULES.map((rule) => rule.id);

export function selectRules(ids?: string[]): Rule[] {
  if (!ids || ids.length === 0) {
    return ALL_RULES;
  }
  const wanted = new Set(ids);
  return ALL_RULES.filter((rule) => wanted.has(rule.id));
}

function appliesTo(rule: Rule, entry: FileEntry): boolean {
  return rule.kinds === undefined || rule.kinds.includes(entry.kind);
}

/** Run the given rules over every entry. A failing rule never aborts the scan. */
export function runRules(entries: FileEntry[], rules: Rule[]): Finding[] {
  const findings: Finding[] = [];
  const seen = new Set<string>();

  for (const entry of entries) {
    const entryFindings: Finding[] = [];
    for (const rule of rules) {
      if (!appliesTo(rule, entry)) {
        continue;
      }
      try {
        entryFindings.push(...rule.check(entry));
      } catch {
        // A misbehaving rule is non-fatal; skip it for this entry.
      }
    }
    for (const finding of applyInlineSuppressions(entry, entryFindings)) {
      const key = `${finding.ruleId}|${finding.file}|${finding.line ?? ""}|${finding.message}`;
      if (!seen.has(key)) {
        seen.add(key);
        findings.push(finding);
      }
    }
  }
  return findings;
}
