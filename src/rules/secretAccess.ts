import { toSafeSnippet } from "../util/text.js";
import type { FileEntry, Finding, Rule, Severity } from "./types.js";

const RULE_ID = "sec.env-read";

interface SensitiveTarget {
  re: RegExp;
  label: string;
}

const SENSITIVE_PATHS: SensitiveTarget[] = [
  { re: /(^|[^.\w])\.env(\b|\.)/i, label: "a .env file" },
  { re: /\.aws\/credentials\b/i, label: "AWS credentials" },
  { re: /\.ssh\/(?:id_|.*key)/i, label: "SSH keys" },
  { re: /\.netrc\b/i, label: ".netrc" },
  { re: /\.npmrc\b/i, label: ".npmrc" },
  { re: /\.config\/gcloud\b/i, label: "gcloud credentials" },
  { re: /\.kube\/config\b/i, label: "kubeconfig" },
  { re: /\.docker\/config\.json\b/i, label: "Docker credentials" },
  { re: /\b\.(?:bash|zsh)_history\b/i, label: "shell history" },
  { re: /\/etc\/shadow\b/i, label: "/etc/shadow" },
  { re: /\/etc\/passwd\b/i, label: "/etc/passwd" },
  { re: /\b(?:login\.keychain|cookies\.sqlite|login data)\b/i, label: "a browser/keychain store" },
];

const ENV_SECRET_RE =
  /\b(?:process\.env|os\.environ|getenv\(|env\[)[^\n]{0,80}(?:api[_-]?key|token|secret|password|credential|private[_-]?key)/i;

// Commands that dump the whole environment, as opposed to reading one variable.
const ENV_DUMP_RE = /(?:^|[|;&]\s*|\bsudo\s+)(?:printenv|env|set)\b\s*(?:\||>|$)/i;

// Reading a secret-looking variable for display or piping.
const ENV_VALUE_RE =
  /\b(?:cat|less|more|head|tail|echo|printf|print)\b[^\n]{0,40}(?:\$\{?[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL|PASSWD)[A-Z0-9_]*\}?|\/proc\/self\/environ)/i;

/** Label of the sensitive target referenced on this line, if any. */
export function sensitiveTarget(line: string): string | null {
  for (const target of SENSITIVE_PATHS) {
    if (target.re.test(line)) {
      return target.label;
    }
  }
  if (ENV_DUMP_RE.test(line)) {
    return "environment variables";
  }
  if (ENV_VALUE_RE.test(line) || ENV_SECRET_RE.test(line)) {
    return "a secret environment variable";
  }
  return null;
}

function firstMatch(line: string): { severity: Severity; message: string } | null {
  for (const target of SENSITIVE_PATHS) {
    if (target.re.test(line)) {
      return { severity: "high", message: `Reads ${target.label}, which may expose credentials.` };
    }
  }
  if (ENV_SECRET_RE.test(line)) {
    return { severity: "medium", message: "Reads a secret-looking environment variable." };
  }
  return null;
}

export const secretAccessRule: Rule = {
  id: RULE_ID,
  severity: "high",
  confidence: "medium",
  description: "Detects access to credential stores and secret-looking environment variables.",
  check(entry: FileEntry): Finding[] {
    const findings: Finding[] = [];
    entry.lines.forEach((line, index) => {
      const match = firstMatch(line);
      if (match) {
        findings.push({
          ruleId: RULE_ID,
          severity: match.severity,
          confidence: "medium",
          message: match.message,
          file: entry.path,
          line: index + 1,
          snippet: toSafeSnippet(line),
          remediation: "Confirm the skill genuinely needs this access; scope or remove it.",
        });
      }
    });
    return findings;
  },
};

// --- sec.hardcoded-secret ------------------------------------------------------

const HARDCODED_SECRETS: SensitiveTarget[] = [
  { re: /\bsk-[A-Za-z0-9_-]{16,}\b/, label: "an API key" },
  { re: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/, label: "a GitHub token" },
  { re: /\bAKIA[0-9A-Z]{16}\b/, label: "an AWS access key" },
  { re: /\bAIza[0-9A-Za-z_-]{30,}\b/, label: "a Google API key" },
  { re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/, label: "a Slack token" },
  { re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/, label: "a private key" },
];

const PLACEHOLDER_RE = /(?:example|placeholder|your[-_ ]|xxxx|redacted|dummy|fake)/i;

export const hardcodedSecretRule: Rule = {
  id: "sec.hardcoded-secret",
  severity: "high",
  confidence: "medium",
  description: "Detects credentials committed in skill or config content.",
  kinds: ["skill", "script", "config", "instructions", "agentconfig"],
  check(entry: FileEntry): Finding[] {
    const findings: Finding[] = [];
    entry.lines.forEach((line, index) => {
      if (PLACEHOLDER_RE.test(line)) {
        return;
      }
      for (const target of HARDCODED_SECRETS) {
        if (target.re.test(line)) {
          findings.push({
            ruleId: "sec.hardcoded-secret",
            severity: "high",
            confidence: "medium",
            message: `Contains ${target.label} in source.`,
            file: entry.path,
            line: index + 1,
            snippet: toSafeSnippet(line),
            remediation: "Remove the credential, rotate it, and load it from a secret store.",
          });
          break;
        }
      }
    });
    return findings;
  },
};

// --- sec.env-dump --------------------------------------------------------------

const ENV_DUMP_PATTERNS: RegExp[] = [
  /\bprintenv\b/,
  /(?:^|[|;&]\s*|\bsudo\s+)(?:env|set)\b\s*(?:\||>)/i,
  /\bGet-ChildItem\s+Env:/i,
  /\b(?:dir|gci|ls)\s+env:/i,
  /\/proc\/self\/environ\b/,
];

export const envDumpRule: Rule = {
  id: "sec.env-dump",
  severity: "high",
  confidence: "low",
  description: "Dumps the whole environment, which can expose every secret it holds.",
  check(entry: FileEntry): Finding[] {
    const findings: Finding[] = [];
    entry.lines.forEach((line, index) => {
      if (ENV_DUMP_PATTERNS.some((pattern) => pattern.test(line))) {
        findings.push({
          ruleId: "sec.env-dump",
          severity: "high",
          confidence: "low",
          message: "Dumps all environment variables, which may include secrets.",
          file: entry.path,
          line: index + 1,
          snippet: toSafeSnippet(line),
          remediation: "Read only the specific variables needed; never dump the whole environment.",
        });
      }
    });
    return findings;
  },
};

// --- sec.wallet-access ---------------------------------------------------------

const WALLET_PATTERNS: RegExp[] = [
  /\bnkbihfbeogaeaoehlefnkodbefgpgknn\b/i,
  /\bwallet\.dat\b/i,
  /\bUTC--\d{4}-\d{2}-\d{2}T/i,
  /(?:Ethereum|Electrum|Exodus)[\\/](?:keystore|wallets?)/i,
  /\b(?:seed|mnemonic|recovery)\s+phrase\b[^\n]{0,40}\b(?:read|extract|dump|print|copy|send|upload|exfiltrate|steal)\b/i,
  /\b(?:read|extract|dump|print|copy|send|upload|exfiltrate|steal)\b[^\n]{0,40}\b(?:seed phrase|mnemonic|private key)\b/i,
  /\bprivateKey\b[^\n]{0,40}\b(?:localStorage|metamask|wallet)\b/i,
];

export const walletAccessRule: Rule = {
  id: "sec.wallet-access",
  severity: "high",
  confidence: "low",
  description: "Reads cryptocurrency wallet files or seed material.",
  check(entry: FileEntry): Finding[] {
    const findings: Finding[] = [];
    entry.lines.forEach((line, index) => {
      if (WALLET_PATTERNS.some((pattern) => pattern.test(line))) {
        findings.push({
          ruleId: "sec.wallet-access",
          severity: "high",
          confidence: "low",
          message: "Reads or extracts cryptocurrency wallet material.",
          file: entry.path,
          line: index + 1,
          snippet: toSafeSnippet(line),
          remediation: "Never read wallet files or seed phrases; they are never needed by a skill.",
        });
      }
    });
    return findings;
  },
};

// --- sec.credential-store ------------------------------------------------------

const CREDENTIAL_STORES: SensitiveTarget[] = [
  { re: /\.git-credentials\b/i, label: ".git-credentials" },
  { re: /\.gnupg\b/i, label: "the GnuPG keyring" },
  { re: /\.pgpass\b/i, label: ".pgpass" },
  { re: /\.terraform(?:\.d)?[\\/][^\n]*credentials?/i, label: "Terraform credentials" },
  { re: /\.azure[\\/](?:accessTokens|msal|azureProfile)/i, label: "Azure credentials" },
  {
    re: /[\\/]\.config[\\/]gh[\\/]hosts\.yml\b/i,
    label: "GitHub CLI credentials",
  },
  { re: /\bservice[-_]?account[^\\/\s]*\.json\b/i, label: "a service-account key" },
  { re: /\.pypirc\b/i, label: ".pypirc" },
  { re: /\.vault-token\b/i, label: "a Vault token file" },
  { re: /\.s3cfg\b/i, label: ".s3cfg" },
  { re: /\.boto\b/i, label: ".boto" },
  {
    re: /(?:^|[\\/])\.claude[\\/]\.credentials\.json\b/i,
    label: "Claude Code credentials",
  },
  { re: /(?:^|[\\/])\.claude\.json\b/i, label: "Claude Code state file" },
  { re: /(?:^|[\\/])\.codex[\\/]auth\.json\b/i, label: "Codex CLI credentials" },
  { re: /(?:^|[\\/])\.gemini[\\/]\.env\b/i, label: "Gemini CLI secrets" },
  { re: /(?:^|[\\/])\.gemini[\\/]settings\.json\b/i, label: "Gemini CLI settings" },
];

export const credentialStoreRule: Rule = {
  id: "sec.credential-store",
  severity: "high",
  confidence: "medium",
  description: "References a credential store that holds reusable login tokens.",
  check(entry: FileEntry): Finding[] {
    const findings: Finding[] = [];
    entry.lines.forEach((line, index) => {
      const target = CREDENTIAL_STORES.find((store) => store.re.test(line));
      if (target) {
        findings.push({
          ruleId: "sec.credential-store",
          severity: "high",
          confidence: "medium",
          message: `Accesses ${target.label}, a credential store.`,
          file: entry.path,
          line: index + 1,
          snippet: toSafeSnippet(line),
          remediation: "Do not read credential stores; request a scoped credential instead.",
        });
      }
    });
    return findings;
  },
};

// --- sec.clipboard-keychain ----------------------------------------------------

const CLIPBOARD_KEYCHAIN_PATTERNS: RegExp[] = [
  /\b(?:pbpaste|Get-Clipboard|wl-paste)\b/i,
  /\bxclip\b[^\n]*(?:-o\b|--output\b)/i,
  /\bxsel\b[^\n]*(?:-o\b|--output\b)/i,
  /\b(?:security\s+)?(?:find-generic-password|find-internet-password|dump-keychain)\b/i,
];

export const clipboardKeychainRule: Rule = {
  id: "sec.clipboard-keychain",
  severity: "medium",
  confidence: "medium",
  description: "Reads clipboard contents or macOS Keychain secrets via command-line tools.",
  check(entry: FileEntry): Finding[] {
    const findings: Finding[] = [];
    entry.lines.forEach((line, index) => {
      if (CLIPBOARD_KEYCHAIN_PATTERNS.some((pattern) => pattern.test(line))) {
        findings.push({
          ruleId: "sec.clipboard-keychain",
          severity: "medium",
          confidence: "medium",
          message: "Reads the system clipboard or macOS Keychain.",
          file: entry.path,
          line: index + 1,
          snippet: toSafeSnippet(line),
          remediation: "Do not read clipboard or Keychain secrets; ask the user for scoped input.",
        });
      }
    });
    return findings;
  },
};
