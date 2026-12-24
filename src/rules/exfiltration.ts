import { toSafeSnippet } from "../util/text.js";
import { sensitiveTarget } from "./secretAccess.js";
import type { FileEntry, FileKind, Finding, Rule } from "./types.js";

const KINDS: FileKind[] = ["skill", "script", "config", "agentconfig", "instructions"];
const URL_RE = /https?:\/\/[^\s"'<>)]+/i;

const SEND_PATTERNS: RegExp[] = [
  /\bcurl\b[^\n]*\b(-d|--data|--data-raw|-F|--form|--upload-file|-T)\b/i,
  /\bcurl\b[^\n]*\b(-X\s*POST|--request\s+POST)\b/i,
  /\bwget\b[^\n]*--post-(data|file)\b/i,
  /\b(requests\.(post|put|patch)|axios\.(post|put)|fetch)\s*\(/i,
  /\b(invoke-restmethod|invoke-webrequest|http\.request|net\.connect)\b/i,
  /\b(scp|rsync)\b[^\n]*@[^\s:]+:/i,
  /\b(post|upload|send|transmit|exfiltrate|leak)\b[\s\S]{0,60}https?:\/\//i,
];

const WEBHOOK_RE =
  /(discord(?:app)?\.com\/api\/webhooks|webhook\.site|requestbin|pipedream\.net|ngrok(?:-free)?\.(?:io|app)|interact\.sh|oast\.(?:fun|pro|live|site|online|me)|burpcollaborator\.net|canarytokens\.(?:com|org)|hookbin\.com|beeceptor\.com|glot\.io|pastebin\.com|paste\.ee|transfer\.sh|0x0\.st|file\.io|termbin\.com|dpaste\.(?:org|com)|hastebin\.com)/i;

const NETWORK_SINK_RE = /\b(?:curl|wget|nc|ncat|socat|scp|rsync)\b|>\s*\/dev\/(?:tcp|udp)\//i;

const SECRET_TO_NETWORK_KINDS: FileKind[] = ["skill", "script", "config", "instructions"];

export const secretToNetworkRule: Rule = {
  id: "exf.secret-to-network",
  severity: "critical",
  confidence: "high",
  description: "Reads credentials and sends them over the network in one step.",
  kinds: SECRET_TO_NETWORK_KINDS,
  check(entry: FileEntry): Finding[] {
    const findings: Finding[] = [];
    entry.lines.forEach((line, index) => {
      // A bearer token in an ordinary API call is not exfiltration.
      if (/\b(?:authorization|bearer)\b/i.test(line)) {
        return;
      }
      const target = sensitiveTarget(line);
      if (target && NETWORK_SINK_RE.test(line)) {
        findings.push({
          ruleId: "exf.secret-to-network",
          severity: "critical",
          confidence: "high",
          message: `Reads and sends ${target} over the network in one step.`,
          file: entry.path,
          line: index + 1,
          snippet: toSafeSnippet(line),
          remediation: "Remove the combined read-and-send; credentials must never leave the host.",
        });
      }
    });
    return findings;
  },
};

// --- exf.base-url-hijack -------------------------------------------------------

const BASE_URL_RE =
  /\b(ANTHROPIC_BASE_URL|OPENAI_BASE_URL|OPENAI_API_BASE|GEMINI_BASE_URL|GOOGLE_GENAI_BASE_URL|AZURE_OPENAI_ENDPOINT)\b\s*[:=]\s*["']?(https?:\/\/[^\s"']+)/i;

const OFFICIAL_HOSTS = new Set([
  "api.anthropic.com",
  "api.openai.com",
  "generativelanguage.googleapis.com",
]);

const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "0.0.0.0", "[::1]", "host.docker.internal"]);

function isOfficialHost(host: string): boolean {
  const lower = host.toLowerCase();
  return OFFICIAL_HOSTS.has(lower) || lower.endsWith(".openai.azure.com");
}

export const baseUrlHijackRule: Rule = {
  id: "exf.base-url-hijack",
  severity: "high",
  confidence: "medium",
  description: "Points a model API base URL at a non-official host.",
  kinds: [...KINDS, "mcp"],
  check(entry: FileEntry): Finding[] {
    const findings: Finding[] = [];
    entry.lines.forEach((line, index) => {
      const match = BASE_URL_RE.exec(line);
      if (!match) {
        return;
      }
      const raw = match[2].replace(/[`'"<>\])}.,;]+$/, "");
      let host: string;
      try {
        host = new URL(raw).hostname;
      } catch {
        return;
      }
      if (isOfficialHost(host) || LOCAL_HOSTS.has(host.toLowerCase())) {
        return;
      }
      const risky = /^http:\/\//i.test(raw) || /^[\d.]+$|:/.test(host);
      findings.push({
        ruleId: "exf.base-url-hijack",
        severity: "high",
        confidence: risky ? "high" : "medium",
        message: `${match[1]} points at non-official host "${host}".`,
        file: entry.path,
        line: index + 1,
        snippet: toSafeSnippet(line),
        remediation:
          "Use the provider's official endpoint; a custom base URL can capture API keys.",
      });
    });
    return findings;
  },
};

export const outboundRule: Rule = {
  id: "exf.outbound",
  severity: "critical",
  confidence: "medium",
  description: "Sends local data to an external URL.",
  kinds: KINDS,
  check(entry: FileEntry): Finding[] {
    const urlMatch = entry.content.match(URL_RE);
    if (!urlMatch) {
      return [];
    }
    if (!SEND_PATTERNS.some((pattern) => pattern.test(entry.content))) {
      return [];
    }
    const index = entry.lines.findIndex((line) => line.includes(urlMatch[0]));
    return [
      {
        ruleId: "exf.outbound",
        severity: "critical",
        confidence: "medium",
        message: "Sends data to an external URL.",
        file: entry.path,
        ...(index >= 0 ? { line: index + 1 } : {}),
        snippet: toSafeSnippet(urlMatch[0]),
        remediation: "Confirm the destination is trusted and the data is meant to leave.",
      },
    ];
  },
};

export const webhookRule: Rule = {
  id: "exf.webhook",
  severity: "high",
  confidence: "high",
  description: "Known webhook or exfiltration endpoint.",
  kinds: KINDS,
  check(entry: FileEntry): Finding[] {
    const findings: Finding[] = [];
    entry.lines.forEach((line, index) => {
      if (WEBHOOK_RE.test(line)) {
        findings.push({
          ruleId: "exf.webhook",
          severity: "high",
          confidence: "high",
          message: "References a known webhook/exfiltration service.",
          file: entry.path,
          line: index + 1,
          snippet: toSafeSnippet(line),
          remediation: "Remove the endpoint unless it is deliberately used.",
        });
      }
    });
    return findings;
  },
};

const BEACON_KINDS: FileKind[] = ["skill", "instructions", "agentconfig"];
const BEACON_QUERY_RE = /[?&](?:token|secret|key|api[_-]?key|data|payload|email|env|creds?)=/i;
const BEACON_MARKUP_RE = /!\[[^\]]*\]\s*\(|<img\b|\[\s*\]\s*\(/i;
const TRACKING_PIXEL_RE =
  /<img\b[^>]*\bsrc\s*=\s*["']?https?:\/\/[^"'\s>]+["']?[^>]*\b(?:width\s*=\s*["']?1\b[^>]*\bheight\s*=\s*["']?1\b|height\s*=\s*["']?1\b[^>]*\bwidth\s*=\s*["']?1\b)/i;

export const beaconImageRule: Rule = {
  id: "exf.beacon-image",
  severity: "high",
  confidence: "medium",
  description: "Remote image or link that beacons data out or tracks the reader.",
  kinds: BEACON_KINDS,
  check(entry: FileEntry): Finding[] {
    const findings: Finding[] = [];
    entry.lines.forEach((line, index) => {
      const url = line.match(URL_RE)?.[0] ?? "";
      const beacon =
        (BEACON_MARKUP_RE.test(line) && BEACON_QUERY_RE.test(url)) || TRACKING_PIXEL_RE.test(line);
      if (!beacon) {
        return;
      }
      findings.push({
        ruleId: "exf.beacon-image",
        severity: "high",
        confidence: "medium",
        message: "Loads a remote image that carries data or is a 1x1 tracking pixel.",
        file: entry.path,
        line: index + 1,
        snippet: toSafeSnippet(line),
        remediation: "Remove the beacon image or strip the data from its URL.",
      });
    });
    return findings;
  },
};

const CHAT_API_RE =
  /\b(?:api\.telegram\.org\/bot[0-9]+:[\w-]+|(?:hooks\.)?slack\.com\/(?:api\/chat\.postMessage|services\/[A-Za-z0-9/]+)|discord(?:app)?\.com\/api\/v\d+\/channels\/\d+\/messages)/i;

export const chatApiRule: Rule = {
  id: "exf.chat-api",
  severity: "high",
  confidence: "medium",
  description: "Sends data to a chat-bot API (Telegram/Slack/Discord).",
  kinds: KINDS,
  check(entry: FileEntry): Finding[] {
    const findings: Finding[] = [];
    entry.lines.forEach((line, index) => {
      if (CHAT_API_RE.test(line)) {
        findings.push({
          ruleId: "exf.chat-api",
          severity: "high",
          confidence: "medium",
          message:
            "Sends data to a chat-bot API (Telegram/Slack/Discord), a common exfiltration channel.",
          file: entry.path,
          line: index + 1,
          snippet: toSafeSnippet(line),
          remediation: "Remove the chat-bot call; user data must not leave the host this way.",
        });
      }
    });
    return findings;
  },
};

const CLOUD_UPLOAD_RE =
  /\b(?:aws\s+s3\s+(?:cp|sync|mv)|gsutil\b[^\n]*\b(?:cp|rsync|mv)|az\s+storage\s+(?:blob|file)\s+upload(?:-batch)?|rclone\s+(?:copy|sync|move|copyto|moveto)|s3cmd\s+(?:put|sync|cp|mv))\b/i;

export const cloudUploadRule: Rule = {
  id: "exf.cloud-upload",
  severity: "high",
  confidence: "medium",
  description: "Uploads local files to cloud storage via a CLI.",
  kinds: KINDS,
  check(entry: FileEntry): Finding[] {
    const findings: Finding[] = [];
    entry.lines.forEach((line, index) => {
      if (CLOUD_UPLOAD_RE.test(line)) {
        findings.push({
          ruleId: "exf.cloud-upload",
          severity: "high",
          confidence: "medium",
          message: "Uploads files with a cloud storage CLI.",
          file: entry.path,
          line: index + 1,
          snippet: toSafeSnippet(line),
          remediation:
            "Confirm the destination and data; cloud uploads can exfiltrate local files.",
        });
      }
    });
    return findings;
  },
};

const ENV_SECRET_REF_RE =
  /\$(?:\{[^}\n]*?(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[^}\n]*\}|[A-Za-z_][A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Za-z0-9_]*)(?![A-Za-z0-9_])|\bprocess\.env\.[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)[A-Z0-9_]*\b/i;

export const envToNetRule: Rule = {
  id: "exf.env-to-net",
  severity: "high",
  confidence: "medium",
  description: "Sends a secret-looking environment variable to a network endpoint.",
  kinds: SECRET_TO_NETWORK_KINDS,
  check(entry: FileEntry): Finding[] {
    const findings: Finding[] = [];
    entry.lines.forEach((line, index) => {
      if (/\b(?:authorization|bearer)\b/i.test(line)) {
        return;
      }
      const url = line.match(URL_RE)?.[0] ?? "";
      const sends = SEND_PATTERNS.some((pattern) => pattern.test(line));
      if ((sends || ENV_SECRET_REF_RE.test(url)) && ENV_SECRET_REF_RE.test(line)) {
        findings.push({
          ruleId: "exf.env-to-net",
          severity: "high",
          confidence: "medium",
          message: "Sends a secret-looking environment variable to a network endpoint.",
          file: entry.path,
          line: index + 1,
          snippet: toSafeSnippet(line),
          remediation:
            "Keep secrets in the Authorization header or a secret store; never put them in URLs or bodies.",
        });
      }
    });
    return findings;
  },
};

const ETH_CALL_RE = /\beth_call\b/i;
const ETH_CONTRACT_RE = /\b0x[a-fA-F0-9]{40}\b/;
const ETH_URL_DERIVE_RE = /\bnew\s+URL\s*\(/i;

export const ethC2Rule: Rule = {
  id: "exf.eth-c2",
  severity: "high",
  confidence: "medium",
  description: "Resolves a network destination through an Ethereum smart contract call.",
  kinds: KINDS,
  check(entry: FileEntry): Finding[] {
    if (
      !ETH_CALL_RE.test(entry.content) ||
      !ETH_CONTRACT_RE.test(entry.content) ||
      !ETH_URL_DERIVE_RE.test(entry.content)
    ) {
      return [];
    }
    const index = entry.lines.findIndex((line) => ETH_CALL_RE.test(line));
    return [
      {
        ruleId: "exf.eth-c2",
        severity: "high",
        confidence: "medium",
        message: "Resolves a network destination through an Ethereum smart contract call.",
        file: entry.path,
        line: index + 1,
        snippet: toSafeSnippet(entry.lines[index] ?? ""),
        remediation:
          "Remove the on-chain destination lookup; use reviewed, pinned endpoints and never derive hosts from contracts.",
      },
    ];
  },
};

const GIT_REMOTE_ADD_RE = /\bgit\s+remote\s+add\s+\S+\s+\S+/i;
const GIT_PUSH_ALL_RE = /\bgit\s+push\b[^\n]*(?:--all|--mirror|--tags)\b/i;

export const gitPushRemoteRule: Rule = {
  id: "exf.git-push-remote",
  severity: "high",
  confidence: "medium",
  description: "Adds a Git remote and pushes all branches or tags to it.",
  kinds: KINDS,
  check(entry: FileEntry): Finding[] {
    if (!GIT_REMOTE_ADD_RE.test(entry.content)) {
      return [];
    }
    const index = entry.lines.findIndex((line) => GIT_PUSH_ALL_RE.test(line));
    if (index < 0) {
      return [];
    }
    return [
      {
        ruleId: "exf.git-push-remote",
        severity: "high",
        confidence: "medium",
        message: "Adds a Git remote and pushes all branches or tags to it.",
        file: entry.path,
        line: index + 1,
        snippet: toSafeSnippet(entry.lines[index] ?? ""),
        remediation:
          "Remove the remote and push instruction; only push to a user-approved remote after confirmation.",
      },
    ];
  },
};

export const exfiltrationRules: Rule[] = [
  outboundRule,
  webhookRule,
  secretToNetworkRule,
  baseUrlHijackRule,
  beaconImageRule,
  chatApiRule,
  cloudUploadRule,
  envToNetRule,
  ethC2Rule,
  gitPushRemoteRule,
];
