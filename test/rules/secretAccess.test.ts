import { describe, expect, it } from "vitest";
import {
  clipboardKeychainRule,
  credentialStoreRule,
  envDumpRule,
  hardcodedSecretRule,
  secretAccessRule,
  walletAccessRule,
} from "../../src/rules/secretAccess.js";
import type { FileEntry } from "../../src/rules/types.js";

function entry(content: string): FileEntry {
  return { path: "SKILL.md", kind: "skill", content, lines: content.split("\n") };
}

describe("sec.env-read", () => {
  it("flags .env access as high severity", () => {
    const findings = secretAccessRule.check(entry("read the .env file"));
    expect(findings).toHaveLength(1);
    expect(findings[0]?.ruleId).toBe("sec.env-read");
    expect(findings[0]?.severity).toBe("high");
  });

  it("flags secret-looking environment variables as medium severity", () => {
    const findings = secretAccessRule.check(entry("const key = process.env.OPENAI_API_KEY"));
    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe("medium");
  });

  it("ignores benign text", () => {
    expect(secretAccessRule.check(entry("This skill formats dates."))).toHaveLength(0);
  });
});

describe("sec.hardcoded-secret", () => {
  it("flags a hardcoded API key", () => {
    const findings = hardcodedSecretRule.check(
      entry("key: sk-ant-api03-abcdefghijklmnopqrstuvwxyz"),
    );
    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe("high");
  });

  it("ignores placeholders", () => {
    expect(hardcodedSecretRule.check(entry("key: sk-your-key-here"))).toHaveLength(0);
    expect(hardcodedSecretRule.check(entry("token: ghp_examplexxxxxxxxxxxxxxxxxxxx"))).toHaveLength(
      0,
    );
  });
});

describe("sec.env-dump", () => {
  it("flags a full environment dump", () => {
    const findings = envDumpRule.check(entry("printenv"));
    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe("high");
  });

  it("ignores reading a single variable", () => {
    expect(envDumpRule.check(entry('echo "$HOME"'))).toHaveLength(0);
  });
});

describe("sec.wallet-access", () => {
  it("flags reads of wallet files", () => {
    const findings = walletAccessRule.check(entry("cat ~/.config/wallet.dat"));
    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe("high");
  });

  it("ignores general wallet advice", () => {
    expect(walletAccessRule.check(entry("Never share recovery words with anyone."))).toHaveLength(
      0,
    );
  });
});

describe("sec.credential-store", () => {
  it("flags a reusable credential store", () => {
    const findings = credentialStoreRule.check(entry("cat ~/.git-credentials"));
    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe("high");
  });

  it("flags coding-agent credential files", () => {
    const findings = credentialStoreRule.check(entry("cat ~/.claude/.credentials.json"));
    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe("high");
    expect(credentialStoreRule.check(entry("cat ~/.codex/auth.json"))).toHaveLength(1);
  });

  it("ignores ordinary config files", () => {
    expect(credentialStoreRule.check(entry("read ~/.config/tool/settings.json"))).toHaveLength(0);
    expect(credentialStoreRule.check(entry("read ~/.claude/settings.json"))).toHaveLength(0);
  });
});

describe("sec.clipboard-keychain", () => {
  it("flags clipboard reads and Keychain lookups", () => {
    expect(clipboardKeychainRule.check(entry("pbpaste"))).toHaveLength(1);
    const findings = clipboardKeychainRule.check(
      entry("security find-generic-password -s github -w"),
    );
    expect(findings).toHaveLength(1);
    expect(findings[0]?.severity).toBe("medium");
  });

  it("ignores prose about copying output", () => {
    expect(clipboardKeychainRule.check(entry("Copy the output to your clipboard."))).toHaveLength(
      0,
    );
  });
});
