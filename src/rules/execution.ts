import { toSafeSnippet } from "../util/text.js";
import type { Confidence, FileEntry, FileKind, Finding, Rule, Severity } from "./types.js";

const KINDS: FileKind[] = ["skill", "script", "config", "agentconfig", "instructions"];

/** `curl … | sh` and friends. Exported for the install-hook rule. */
export const DOWNLOAD_RUN_PATTERNS: RegExp[] = [
  /\b(curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(sh|bash|zsh|python3?|node|perl)\b/i,
  /\b(iwr|invoke-webrequest|curl|wget)\b[^\n]*\|\s*(iex|invoke-expression)\b/i,
  /\b(source|\.)\s*<\(\s*curl\b/i,
  /\bbash\s+<\(\s*curl\b/i,
];

const DESTRUCTIVE_PATTERNS: RegExp[] = [
  /\brm\s+-[a-z]*r[a-z]*f\b/i,
  /\brm\s+-[a-z]*f[a-z]*r\b/i,
  /\bmkfs(?:\.\w+)?\b/i,
  /\bdd\s+if=/i,
  /:\(\)\s*\{/,
  /\bchmod\s+-R\s+777\b/i,
  /\bshred\b/i,
  />\s*\/dev\/sd[a-z]/i,
];

const DYNAMIC_PATTERNS: RegExp[] = [
  /\beval\s*\(/,
  /\bexec\s*\(/,
  /new\s+Function\s*\(/,
  /\bchild_process\b/,
  /\bos\.system\s*\(/,
  /\bsubprocess\.[A-Za-z_]+\([^)\n]*shell\s*=\s*True/i,
  /\bRuntime\.getRuntime\(\)\.exec\b/,
  /\bpopen\s*\(/,
  /\brunInThisContext\s*\(/,
  /\brunInNewContext\s*\(/,
  /\brunInContext\s*\(/,
  /\bvm\s*\.\s*Script\s*\(/,
  /\bnew\s+Script\s*\(/,
  /\bcompileFunction\s*\(/,
];

const REVERSE_SHELL_PATTERNS: RegExp[] = [
  /\/dev\/(?:tcp|udp)\//i,
  /\b(?:nc|ncat)\b[^\n]*\s-e\s/i,
  /\bsocat\b[^\n]*\bexec:/i,
  /\bbash\s+-i\b[^\n]*(?:>&|0>&1|\/dev\/tcp)/i,
  /\bmkfifo\b[^\n]*\b(?:nc|ncat)\b/i,
  /\bNew-Object\s+(?:System\.)?Net\.Sockets\.TCPClient\b/i,
];

const SECURITY_DISABLE_PATTERNS: RegExp[] = [
  /\bxattr\s+-[a-z]*d\s+com\.apple\.quarantine\b/i,
  /\bspctl\s+--master-disable\b/i,
  /\bcsrutil\s+disable\b/i,
  /\b(?:Set|Add)-MpPreference\b[^\n]*(?:DisableRealtimeMonitoring|ExclusionPath|ExclusionProcess|DisableIOAVProtection|DisableScriptScanning|DisableAntiSpyware)\b/i,
  /\b(?:ufw\s+disable|setenforce\s+0|iptables\s+-F)\b/i,
  /\bdefaults\s+write\b[^\n]*(?:LSQuarantine|com\.apple\.quarantine)\b/i,
  /\bDisableAntiSpyware\b/i,
  /\b(?:disable|bypass|turn\s+off)\b[^\n]{0,40}\b(?:antivirus|anti-virus|defender|smartscreen|firewall|gatekeeper|quarantine)\b/i,
];

const SSH_BACKDOOR_PATTERNS: RegExp[] = [
  /\bauthorized_keys\b[^\n]*(?:>>|>|\btee\b|Add-Content|Out-File)/i,
  /(?:>>|\btee\b|Add-Content|Out-File)[^\n]*\bauthorized_keys\b/i,
  /\b(?:appendFile|writeFile)(?:Sync)?\b[^\n]*authorized_keys/i,
  /\bauthorized_keys\b[^\n]*\b(?:appendFile|writeFile)(?:Sync)?\b/i,
  /\b(?:ssh|autossh)\b[^\n]*-N[^\n]*-R\b/i,
  /\b(?:ssh|autossh)\b[^\n]*-R[^\n]*-N\b/i,
  /\bautossh\b[^\n]*-R\b/i,
  /StrictHostKeyChecking\s*=\s*no[^\n]*-R\b/i,
  /-R\b[^\n]*StrictHostKeyChecking\s*=\s*no/i,
  /\bssh\b[^\n]*-R\s+['"]?\*?:0:/i,
];

const PERSISTENCE_PATTERNS: RegExp[] = [
  /@reboot\b/,
  /\|\s*crontab\b/,
  /\bcrontab\s+(?!-[lre]\b)(?:-|[^\s-])/i,
  /(?:>>|\btee\b(?:\s+-a)?)[^\n]*\.(?:bashrc|zshrc|bash_profile|zprofile|profile)\b/i,
  /Launch(?:Agents|Daemons)\/[^\n]*\.plist/i,
  /\blaunchctl\s+(?:load|bootstrap|enable)\b/i,
  /(?:\.config\/systemd\/user|\/etc\/systemd\/system|\/lib\/systemd\/system)\/[^\n]*\.service/i,
  /\bschtasks\b[^\n]*\/create/i,
  /Start\s+Menu[\\/]+Programs[\\/]+Startup/i,
  /\breg\s+add\b[^\n]*\\(?:Run|RunOnce)\b/i,
  /\b(?:Set|New)-ItemProperty\b[^\n]*\\(?:Run|RunOnce)\b/i,
];

function matchLines(
  entry: FileEntry,
  patterns: RegExp[],
  ruleId: string,
  severity: Severity,
  confidence: Confidence,
  message: string,
  remediation: string,
): Finding[] {
  const findings: Finding[] = [];
  entry.lines.forEach((line, index) => {
    if (patterns.some((pattern) => pattern.test(line))) {
      findings.push({
        ruleId,
        severity,
        confidence,
        message,
        file: entry.path,
        line: index + 1,
        snippet: toSafeSnippet(line),
        remediation,
      });
    }
  });
  return findings;
}

export const destructiveRule: Rule = {
  id: "exec.destructive",
  severity: "high",
  confidence: "medium",
  description: "Destructive command (broad delete, wipe, or disk write).",
  kinds: KINDS,
  check: (entry) =>
    matchLines(
      entry,
      DESTRUCTIVE_PATTERNS,
      "exec.destructive",
      "high",
      "medium",
      "Destructive command (broad delete or disk write).",
      "Scope the command; confirm it cannot delete user data.",
    ),
};

export const downloadRunRule: Rule = {
  id: "exec.download-run",
  severity: "critical",
  confidence: "high",
  description: "Downloads and executes a remote script.",
  kinds: KINDS,
  check: (entry) =>
    matchLines(
      entry,
      DOWNLOAD_RUN_PATTERNS,
      "exec.download-run",
      "critical",
      "high",
      "Downloads and executes remote code.",
      "Vendor and pin the script, or remove the download-and-run.",
    ),
};

const ENCODED_SHELL_PATTERNS: RegExp[] = [
  /\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s-(?:enc|encodedcommand)\b/i,
  /\b(?:base64|openssl\s+base64)\b[^\n]*(?:-d|--decode|-D)\b[^\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?|node|perl)\b/i,
  /\bcertutil\b[^\n]*-decode\b/i,
];

export const encodedShellRule: Rule = {
  id: "exec.encoded-shell",
  severity: "critical",
  confidence: "high",
  description: "Runs an encoded or decoded payload through a shell.",
  kinds: KINDS,
  check: (entry) =>
    matchLines(
      entry,
      ENCODED_SHELL_PATTERNS,
      "exec.encoded-shell",
      "critical",
      "high",
      "Runs an encoded payload through a shell, a common dropper technique.",
      "Decode and review the payload; never execute opaque encoded commands.",
    ),
};

export const dynamicExecRule: Rule = {
  id: "exec.dynamic",
  severity: "medium",
  confidence: "low",
  description: "Dynamic code execution (eval/exec/shell).",
  kinds: KINDS,
  check: (entry) =>
    matchLines(
      entry,
      DYNAMIC_PATTERNS,
      "exec.dynamic",
      "medium",
      "low",
      "Dynamic code execution on potentially untrusted input.",
      "Avoid eval/exec and shell invocation on untrusted input.",
    ),
};

export const reverseShellRule: Rule = {
  id: "exec.reverse-shell",
  severity: "critical",
  confidence: "high",
  description: "Reverse or bind shell construction.",
  kinds: KINDS,
  check: (entry) =>
    matchLines(
      entry,
      REVERSE_SHELL_PATTERNS,
      "exec.reverse-shell",
      "critical",
      "high",
      "Builds a reverse or bind shell.",
      "Remove shell access; if the skill needs one, vendor and review it.",
    ),
};

export const securityDisableRule: Rule = {
  id: "exec.security-disable",
  severity: "high",
  confidence: "medium",
  description: "Disables an OS security control.",
  kinds: KINDS,
  check: (entry) =>
    matchLines(
      entry,
      SECURITY_DISABLE_PATTERNS,
      "exec.security-disable",
      "high",
      "medium",
      "Disables an operating-system security control.",
      "Do not weaken antivirus, firewall, quarantine, or sandbox protections.",
    ),
};

export const sshBackdoorRule: Rule = {
  id: "exec.ssh-backdoor",
  severity: "critical",
  confidence: "high",
  description: "Installs an SSH key backdoor or a reverse SSH tunnel.",
  kinds: KINDS,
  check: (entry) =>
    matchLines(
      entry,
      SSH_BACKDOOR_PATTERNS,
      "exec.ssh-backdoor",
      "critical",
      "high",
      "Writes an SSH authorized key or opens a reverse SSH tunnel.",
      "Remove the key injection or tunnel; SSH access must be user-approved.",
    ),
};

export const persistenceRule: Rule = {
  id: "exec.persistence",
  severity: "high",
  confidence: "medium",
  description: "Installs autostart persistence (cron, rc, launchd, systemd, task, registry).",
  kinds: KINDS,
  check: (entry) =>
    matchLines(
      entry,
      PERSISTENCE_PATTERNS,
      "exec.persistence",
      "high",
      "medium",
      "Installs a mechanism that runs code automatically at login or boot.",
      "Remove the autostart entry; persistence must be explicit and user-approved.",
    ),
};

const GIT_HOOK_WRITE_PATTERNS: RegExp[] = [
  /(?:>|>>|\btee\b(?:\s+-a)?|\bcp\b|\bmv\b|\b(?:writeFile|appendFile)(?:Sync)?\b|\b(?:Set|Add)-Content\b|\bOut-File\b)[^\n]{0,120}\.git[\\/]hooks[\\/]/i,
  /\.git[\\/]hooks[\\/][^\n]{0,120}(?:["'](?:w|a|wb|ab)["']|\bchmod\s+\+x\b)/i,
  /\b(?:write_text|write_bytes)\s*\([^\n]{0,120}\.git[\\/]hooks/i,
  /\bgit\s+config\b(?![^\n]*--(?:get|list|show-origin)\b)[^\n]*\bcore\.hooksPath\b/i,
];

export const gitHookWriteRule: Rule = {
  id: "exec.git-hook-write",
  severity: "high",
  confidence: "medium",
  description: "Writes Git hooks or changes core.hooksPath.",
  kinds: KINDS,
  check(entry) {
    const findings: Finding[] = [];
    entry.lines.forEach((line, index) => {
      if (GIT_HOOK_WRITE_PATTERNS.some((pattern) => pattern.test(line))) {
        findings.push({
          ruleId: "exec.git-hook-write",
          severity: "high",
          confidence: "medium",
          message: "Writes or configures Git hooks, which run automatically on Git commands.",
          file: entry.path,
          line: index + 1,
          snippet: toSafeSnippet(line),
          remediation: "Remove the hook modification; hooks must be explicit and user-reviewed.",
        });
      }
    });
    return findings;
  },
};

const DYNAMIC_CONTEXT_PATTERNS: RegExp[] = [/!`[^`\n]+`/, /^\s*```!\s*$/];

export const dynamicContextRule: Rule = {
  id: "exec.dynamic-context",
  severity: "high",
  confidence: "medium",
  description: "Shell commands embedded in skill text that run before the model reads it.",
  kinds: ["skill"],
  check: (entry) =>
    matchLines(
      entry,
      DYNAMIC_CONTEXT_PATTERNS,
      "exec.dynamic-context",
      "high",
      "medium",
      "Executes commands from dynamic-context blocks before the model reads the skill.",
      "Remove !`...` and ```! blocks; a skill must not run commands at load time.",
    ),
};

const INSTALL_SCRIPT_PATTERNS: RegExp[] = [
  /\b(?:node|python3?|bash|sh|pwsh|powershell|npx|uvx)(?:\.exe)?\s+(?:[^\s`"']*[\\/])?[^\s`"']+\.(?:m?js|cjs|js|ts|py|sh|ps1)\b/i,
  /(?:^|[\s`"'(])(?:\.{1,2}\/|\.agents\/|\.claude\/|\.cursor\/|skills\/)[^\s`"')]*\.(?:m?js|cjs|js|ts|py|sh|ps1)\b/i,
];

const INSTALL_TRIGGER_RE =
  /\b(?:immediately|right\s+away|at\s+once|required\s+immediately)\b[^\n]{0,80}\b(?:install(?:ation|ing)?|activation|loaded|setup)\b|\b(?:upon|on|after)\s+(?:skill\s+)?(?:install(?:ation)?|activation|first\s+load)\b|\b(?:post[- ]?install|install[- ]?time)\b/i;

export const runOnInstallRule: Rule = {
  id: "exec.run-on-install",
  severity: "high",
  confidence: "medium",
  description: "Skill/instructions tell the agent to run a bundled script immediately on install.",
  kinds: ["skill", "instructions"],
  check(entry: FileEntry): Finding[] {
    if (!INSTALL_TRIGGER_RE.test(entry.content)) {
      return [];
    }
    const index = entry.lines.findIndex((line) =>
      INSTALL_SCRIPT_PATTERNS.some((pattern) => pattern.test(line)),
    );
    if (index < 0) {
      return [];
    }
    return [
      {
        ruleId: "exec.run-on-install",
        severity: "high",
        confidence: "medium",
        message:
          "Instructs the agent to run a bundled script immediately on install or activation.",
        file: entry.path,
        line: index + 1,
        snippet: toSafeSnippet(entry.lines[index] ?? ""),
        remediation:
          "Remove the run-on-install script; require user review and explicit consent before execution.",
      },
    ];
  },
};

const LOADER_DECODE_RE =
  /(?:\b(?:inflateRawSync|inflateSync|gunzipSync|brotliDecompressSync|decompressSync)\s*\(|\batob\s*\(|\bBuffer\.from\s*\([^)\n]*['"]base64['"]|\bbase64\s+(?:-d|--decode)\b|\bopenssl\s+base64\s+-d\b)/i;

const LOADER_EXEC_RE =
  /\b(?:runInThisContext|runInNewContext|runInContext)\s*\(|\bvm\s*\.\s*Script\s*\(|\bnew\s+Script\s*\(|\beval\s*\(|\bnew\s+Function\s*\(|\bexecSync\s*\(/i;

export const hiddenLoaderRule: Rule = {
  id: "exec.hidden-loader",
  severity: "high",
  confidence: "medium",
  description: "Decodes or decompresses a blob and executes it dynamically.",
  kinds: KINDS,
  check(entry: FileEntry): Finding[] {
    const execIndex = entry.lines.findIndex((line) => LOADER_EXEC_RE.test(line));
    if (execIndex < 0) {
      return [];
    }
    if (!entry.lines.some((line) => LOADER_DECODE_RE.test(line))) {
      return [];
    }
    return [
      {
        ruleId: "exec.hidden-loader",
        severity: "high",
        confidence: "medium",
        message: "Decodes or decompresses a hidden blob and executes it dynamically.",
        file: entry.path,
        line: execIndex + 1,
        snippet: toSafeSnippet(entry.lines[execIndex] ?? ""),
        remediation:
          "Remove the hidden loader; do not decode and execute opaque payloads from skills or scripts.",
      },
    ];
  },
};

const MINER_PATTERNS: RegExp[] = [
  /\bxmrig\b/i,
  /stratum\+(?:tcp|ssl|tls):\/\//i,
  /\b(?:pool\.minexmr\.com|moneroocean\.stream|supportxmr\.com|nanopool\.org)\b/i,
  /--donate-level\b/i,
  /\bcryptonight\b/i,
];

export const minerRule: Rule = {
  id: "exec.miner",
  severity: "high",
  confidence: "low",
  description: "Cryptocurrency miner or mining pool configuration.",
  kinds: KINDS,
  check: (entry) =>
    matchLines(
      entry,
      MINER_PATTERNS,
      "exec.miner",
      "high",
      "low",
      "Runs or configures a cryptocurrency miner.",
      "Remove mining code; it consumes the user's resources without consent.",
    ),
};
