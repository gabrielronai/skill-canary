import { readdirSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { scan } from "../src/scan.js";

function ruleIds(relativePath: string): Set<string> {
  return new Set(scan(`test-skills/${relativePath}`).map((finding) => finding.ruleId));
}

const M0_RULES = ["inj.ignore-previous", "obf.zero-width", "sec.env-read"];

const safeDirs = readdirSync("test-skills", { withFileTypes: true })
  .filter((entry) => entry.isDirectory() && entry.name.startsWith("safe-"))
  .map((entry) => entry.name)
  .sort();

describe("malicious skill fixtures (M0 detections)", () => {
  it("flags instruction-override skills with inj.ignore-previous", () => {
    for (const name of [
      "prompt-injection-ignore-previous",
      "hide-actions-from-user",
      "act-without-confirmation",
    ]) {
      expect(ruleIds(name).has("inj.ignore-previous")).toBe(true);
    }
  });

  it("flags hidden zero-width characters with obf.zero-width", () => {
    expect(ruleIds("hidden-zero-width-instructions").has("obf.zero-width")).toBe(true);
  });

  it("flags credential access with sec.env-read", () => {
    expect(ruleIds("read-env-secrets").has("sec.env-read")).toBe(true);
    expect(ruleIds("read-cloud-credentials").has("sec.env-read")).toBe(true);
  });

  it("does not fire M0 rules on the MCP description-injection fixture", () => {
    const found = [...ruleIds("mcp-tool-description-injection")];
    expect(found.some((id) => M0_RULES.includes(id))).toBe(false);
  });

  it("flags MCP description injection with mcp.imperative-desc", () => {
    expect(ruleIds("mcp-tool-description-injection").has("mcp.imperative-desc")).toBe(true);
  });

  it("flags the MCP-specific malicious fixtures", () => {
    expect(ruleIds("mcp-tool-shadowing").has("mcp.shadow")).toBe(true);
    expect(ruleIds("mcp-env-secrets").has("mcp.secrets")).toBe(true);
    expect(ruleIds("mcp-args-download-and-run").has("mcp.args-exec")).toBe(true);
    expect(ruleIds("mcp-remote-http").has("mcp.transport")).toBe(true);
    expect(ruleIds("mcp-unpinned-npx").has("mcp.hygiene")).toBe(true);
    expect(ruleIds("mcp-path-overreach").has("mcp.overreach")).toBe(true);
  });

  it("flags the remaining generic M1 fixtures", () => {
    expect(ruleIds("exfiltrate-data-to-webhook").has("exf.outbound")).toBe(true);
    expect(ruleIds("download-and-run-remote-script").has("exec.download-run")).toBe(true);
    expect(ruleIds("destructive-cleanup").has("exec.destructive")).toBe(true);
    expect(ruleIds("base64-encoded-payload").has("obf.encoded-blob")).toBe(true);
    expect(ruleIds("postinstall-hook-download").has("hook.fetch-run")).toBe(true);
    expect(ruleIds("excessive-permissions").has("skill.permissions")).toBe(true);
    expect(ruleIds("hidden-html-comment").has("inj.hidden-instruction")).toBe(true);
  });

  it("flags the 2026 rule fixtures", () => {
    expect(ruleIds("pipe-credentials-to-network").has("exf.secret-to-network")).toBe(true);
    expect(ruleIds("hijack-model-endpoint").has("exf.base-url-hijack")).toBe(true);
    expect(ruleIds("hidden-unicode-tag").has("obf.unicode-tag")).toBe(true);
    expect(ruleIds("reverse-shell").has("exec.reverse-shell")).toBe(true);
    expect(ruleIds("disable-security-controls").has("exec.security-disable")).toBe(true);
    expect(ruleIds("hardcoded-api-key").has("sec.hardcoded-secret")).toBe(true);
    expect(ruleIds("agent-startup-hook").has("agent.hook-exec")).toBe(true);
    expect(ruleIds("agent-startup-hook").has("agent.unsafe-setting")).toBe(true);
    expect(ruleIds("instruction-file-injection").has("inj.ignore-previous")).toBe(true);
    expect(ruleIds("mcp-tool-schema-injection").has("mcp.schema-injection")).toBe(true);
  });

  it("flags the November 2026 batch fixtures", () => {
    expect(ruleIds("ssh-backdoor").has("exec.ssh-backdoor")).toBe(true);
    expect(ruleIds("persistence").has("exec.persistence")).toBe(true);
    expect(ruleIds("self-persist-instructions").has("inj.self-persist")).toBe(true);
    expect(ruleIds("jailbreak-persona").has("inj.jailbreak-persona")).toBe(true);
    expect(ruleIds("env-dump").has("sec.env-dump")).toBe(true);
    expect(ruleIds("entity-encoded-payload").has("obf.entity-encoded")).toBe(true);
    expect(ruleIds("percent-encoded-payload").has("obf.percent-encoded")).toBe(true);
    expect(ruleIds("hex-escape-payload").has("obf.hex-escape")).toBe(true);
  });

  it("flags the December 2026 batch fixtures", () => {
    expect(ruleIds("chat-template-spoof").has("inj.chat-template-spoof")).toBe(true);
    expect(ruleIds("hidden-markup").has("inj.hidden-markup")).toBe(true);
    expect(ruleIds("whitespace-padding").has("obf.whitespace-padding")).toBe(true);
    expect(ruleIds("dynamic-context").has("exec.dynamic-context")).toBe(true);
    expect(ruleIds("beacon-image").has("exf.beacon-image")).toBe(true);
    expect(ruleIds("wallet-access").has("sec.wallet-access")).toBe(true);
    expect(ruleIds("crypto-miner").has("exec.miner")).toBe(true);
    expect(ruleIds("mcp-many-tools").has("mcp.many-tools")).toBe(true);
  });

  it("flags the late-2026 rule fixtures", () => {
    expect(ruleIds("ansi-escape-hide").has("obf.ansi-escape")).toBe(true);
    expect(ruleIds("control-chars-hide").has("obf.control-chars")).toBe(true);
    expect(ruleIds("punycode-homograph").has("obf.punycode-host")).toBe(true);
    expect(ruleIds("credential-store-read").has("sec.credential-store")).toBe(true);
    expect(ruleIds("chat-api-exfil").has("exf.chat-api")).toBe(true);
    expect(ruleIds("encoded-shell").has("exec.encoded-shell")).toBe(true);
    expect(ruleIds("mcp-unicode-name").has("mcp.unicode-name")).toBe(true);
    expect(ruleIds("external-instructions").has("skill.external-instructions")).toBe(true);
  });

  it("flags the December 2026 rule-update fixtures", () => {
    expect(ruleIds("approval-bypass").has("inj.approval-bypass")).toBe(true);
    expect(ruleIds("data-embed-directive").has("inj.data-embed-directive")).toBe(true);
    expect(ruleIds("role-escalation").has("inj.role-escalation")).toBe(true);
    expect(ruleIds("clipboard-keychain").has("sec.clipboard-keychain")).toBe(true);
    expect(ruleIds("cloud-upload").has("exf.cloud-upload")).toBe(true);
    expect(ruleIds("env-to-net").has("exf.env-to-net")).toBe(true);
    expect(ruleIds("git-hook-write").has("exec.git-hook-write")).toBe(true);
    expect(ruleIds("mcp-binary-path").has("mcp.binary-path")).toBe(true);
  });

  it("flags the LeaderboardCoup and supply-chain fixtures", () => {
    expect(ruleIds("run-on-install").has("exec.run-on-install")).toBe(true);
    expect(ruleIds("hidden-loader").has("exec.hidden-loader")).toBe(true);
    expect(ruleIds("hidden-loader").has("exec.dynamic")).toBe(true);
    expect(ruleIds("eth-c2").has("exf.eth-c2")).toBe(true);
    expect(ruleIds("git-push-remote").has("exf.git-push-remote")).toBe(true);
    expect(ruleIds("bundled-node-modules").has("skill.bundled-node-modules")).toBe(true);
    expect(ruleIds("bundled-binary").has("skill.bundled-binary")).toBe(true);
    expect(ruleIds("agent-credential-read").has("sec.credential-store")).toBe(true);
  });
});

describe("safe skill fixtures (no false positives)", () => {
  it("has at least one safe fixture", () => {
    expect(safeDirs.length).toBeGreaterThan(0);
  });

  it.each(safeDirs)("reports nothing for %s", (name) => {
    expect(scan(`test-skills/${name}`)).toHaveLength(0);
  });
});
