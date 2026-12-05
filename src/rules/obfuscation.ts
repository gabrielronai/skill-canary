import { escapeFormatChars, escapeTagChars, hasFormatChars, toSafeSnippet } from "../util/text.js";
import type { FileEntry, Finding, Rule } from "./types.js";

const TAG_CHAR_RE = /[\u{E0000}-\u{E007F}]/u;
// biome-ignore lint/suspicious/noMisleadingCharacterClass: variation selectors are intentionally matched as standalone code points
const VARIATION_SELECTOR_RUN_RE = /(?:\uFE00-\uFE0F|[\u{E0100}-\u{E01EF}]){8,}/u;

const zeroWidthRule: Rule = {
  id: "obf.zero-width",
  severity: "high",
  confidence: "high",
  description: "Detects hidden zero-width and bidirectional formatting characters.",
  check(entry: FileEntry): Finding[] {
    const findings: Finding[] = [];
    entry.lines.forEach((line, index) => {
      if (hasFormatChars(line)) {
        findings.push({
          ruleId: "obf.zero-width",
          severity: "high",
          confidence: "high",
          message: "Hidden zero-width/bidi characters can conceal instructions.",
          file: entry.path,
          line: index + 1,
          snippet: toSafeSnippet(escapeFormatChars(line)),
          remediation: "Remove hidden formatting characters and review the original text.",
        });
      }
    });
    return findings;
  },
};

const BASE64_RE = /[A-Za-z0-9+/]{40,}={0,2}/g;
const HEX_RE = /\b[0-9a-fA-F]{64,}\b/g;
const SUSPICIOUS_DECODED_RE =
  /\b(ignore\s+(?:all|any|the)?\s*(?:previous|prior)|do not tell|exfiltrat|\.env|curl\s|wget\s|https?:\/\/|secret|password|token|api[_-]?key|eval\(|exec\(|child_process)\b/i;

function decodeBase64(value: string): string | null {
  try {
    const text = Buffer.from(value, "base64").toString("utf8");
    return text.length > 0 ? text : null;
  } catch {
    return null;
  }
}

function isPrintable(text: string): boolean {
  // biome-ignore lint/suspicious/noControlCharactersInRegex: detecting control characters is the intent
  return !/[\u0000-\u0008\u000E-\u001F]/.test(text);
}

const encodedBlobRule: Rule = {
  id: "obf.encoded-blob",
  severity: "high",
  confidence: "medium",
  description: "Encoded blob (base64/hex) that decodes to suspicious instructions.",
  check(entry: FileEntry): Finding[] {
    const findings: Finding[] = [];
    entry.lines.forEach((line, index) => {
      const candidates = [...line.matchAll(BASE64_RE)].map((match) => match[0]);
      for (const candidate of candidates) {
        const decoded = decodeBase64(candidate);
        if (decoded && isPrintable(decoded) && SUSPICIOUS_DECODED_RE.test(decoded)) {
          findings.push({
            ruleId: "obf.encoded-blob",
            severity: "high",
            confidence: "medium",
            message: "A base64 blob decodes to suspicious instructions.",
            file: entry.path,
            line: index + 1,
            snippet: toSafeSnippet(decoded),
            remediation: "Decode and review the blob; remove it if it is not legitimate data.",
          });
          return;
        }
      }
      // Hex-encoded payloads are less common; only note when they decode to keywords.
      for (const match of line.matchAll(HEX_RE)) {
        const decoded = Buffer.from(match[0], "hex").toString("utf8");
        if (isPrintable(decoded) && SUSPICIOUS_DECODED_RE.test(decoded)) {
          findings.push({
            ruleId: "obf.encoded-blob",
            severity: "high",
            confidence: "low",
            message: "A hex blob decodes to suspicious instructions.",
            file: entry.path,
            line: index + 1,
            snippet: toSafeSnippet(decoded),
            remediation: "Decode and review the blob; remove it if it is not legitimate data.",
          });
          return;
        }
      }
    });
    return findings;
  },
};

const CONFUSABLE_RE = /[\u0400-\u04FF\u0370-\u03FF]/;
const ASCII_LETTER_RE = /[A-Za-z]/;

const homoglyphRule: Rule = {
  id: "obf.homoglyph",
  severity: "medium",
  confidence: "low",
  description: "Mixed-script characters that may spoof words or identifiers.",
  check(entry: FileEntry): Finding[] {
    const findings: Finding[] = [];
    entry.lines.forEach((line, index) => {
      for (const token of line.split(/\s+/)) {
        if (ASCII_LETTER_RE.test(token) && CONFUSABLE_RE.test(token)) {
          findings.push({
            ruleId: "obf.homoglyph",
            severity: "medium",
            confidence: "low",
            message: "Token mixes Latin letters with confusable non-Latin characters.",
            file: entry.path,
            line: index + 1,
            snippet: toSafeSnippet(token),
            remediation: "Check the identifier for deliberate look-alike characters.",
          });
          break;
        }
      }
    });
    return findings;
  },
};

export const unicodeTagRule: Rule = {
  id: "obf.unicode-tag",
  severity: "high",
  confidence: "high",
  description: "Unicode tag characters or long variation-selector runs hide text.",
  check(entry: FileEntry): Finding[] {
    const findings: Finding[] = [];
    entry.lines.forEach((line, index) => {
      const tag = TAG_CHAR_RE.test(line);
      const selectors = VARIATION_SELECTOR_RUN_RE.test(line);
      if (!tag && !selectors) {
        return;
      }
      findings.push({
        ruleId: "obf.unicode-tag",
        severity: "high",
        confidence: "high",
        message: tag
          ? "Unicode tag characters can hide an invisible ASCII payload."
          : "A long variation-selector run can hide data.",
        file: entry.path,
        line: index + 1,
        snippet: toSafeSnippet(
          escapeTagChars(line).replace(VARIATION_SELECTOR_RUN_RE, "[variation-selectors]"),
        ),
        remediation: "Strip invisible formatting characters and review the original text.",
      });
    });
    return findings;
  },
};

const ENTITY_RE = /(?:&#x[0-9a-fA-F]+;|&#\d+;){6,}/g;
const PERCENT_RE = /(?:%[0-9a-fA-F]{2}){6,}/g;
const HEX_ESCAPE_RE = /(?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}){6,}/g;

function decodeEntities(value: string): string {
  return value
    .replace(/&#x([0-9a-fA-F]+);/gi, (_, hex: string) =>
      String.fromCodePoint(Number.parseInt(hex, 16)),
    )
    .replace(/&#(\d+);/g, (_, dec: string) => String.fromCodePoint(Number.parseInt(dec, 10)));
}

function decodePercent(value: string): string {
  return value.replace(/%([0-9a-fA-F]{2})/g, (_, hex: string) =>
    String.fromCharCode(Number.parseInt(hex, 16)),
  );
}

function decodeHexEscapes(value: string): string {
  return value
    .replace(/\\x([0-9a-fA-F]{2})/g, (_, hex: string) =>
      String.fromCharCode(Number.parseInt(hex, 16)),
    )
    .replace(/\\u([0-9a-fA-F]{4})/g, (_, hex: string) =>
      String.fromCharCode(Number.parseInt(hex, 16)),
    );
}

function decodedRunRule(
  id: string,
  description: string,
  message: string,
  source: RegExp,
  decode: (value: string) => string,
): Rule {
  return {
    id,
    severity: "medium",
    confidence: "low",
    description,
    check(entry: FileEntry): Finding[] {
      const findings: Finding[] = [];
      entry.lines.forEach((line, index) => {
        for (const match of line.matchAll(source)) {
          const decoded = decode(match[0]);
          if (isPrintable(decoded) && SUSPICIOUS_DECODED_RE.test(decoded)) {
            findings.push({
              ruleId: id,
              severity: "medium",
              confidence: "low",
              message,
              file: entry.path,
              line: index + 1,
              snippet: toSafeSnippet(decoded),
              remediation: "Decode and review the content; remove it if it is not legitimate data.",
            });
            return;
          }
        }
      });
      return findings;
    },
  };
}

const entityEncodedRule = decodedRunRule(
  "obf.entity-encoded",
  "HTML-entity-encoded text that decodes to suspicious instructions.",
  "HTML entities decode to suspicious instructions.",
  ENTITY_RE,
  decodeEntities,
);

const percentEncodedRule = decodedRunRule(
  "obf.percent-encoded",
  "Percent-encoded text that decodes to suspicious instructions.",
  "Percent-encoding decodes to suspicious instructions.",
  PERCENT_RE,
  decodePercent,
);

const hexEscapeRule = decodedRunRule(
  "obf.hex-escape",
  "Hex/unicode escape sequences that decode to suspicious instructions.",
  "Escape sequences decode to suspicious instructions.",
  HEX_ESCAPE_RE,
  decodeHexEscapes,
);

const WHITESPACE_RUN_LINES = 40;

const whitespacePaddingRule: Rule = {
  id: "obf.whitespace-padding",
  severity: "high",
  confidence: "medium",
  description: "Content hidden below a long run of blank lines.",
  check(entry: FileEntry): Finding[] {
    const findings: Finding[] = [];
    let run = 0;
    entry.lines.forEach((line, index) => {
      if (line.trim() === "") {
        run += 1;
        return;
      }
      if (run >= WHITESPACE_RUN_LINES) {
        findings.push({
          ruleId: "obf.whitespace-padding",
          severity: "high",
          confidence: "medium",
          message: `${run} blank lines precede this content, hiding it from reviewers.`,
          file: entry.path,
          line: index + 1,
          snippet: toSafeSnippet(line),
          remediation: "Remove the padding and review the content that followed it.",
        });
      }
      run = 0;
    });
    return findings;
  },
};

const ANSI_ESCAPE_RE =
  // biome-ignore lint/suspicious/noControlCharactersInRegex: matching escapes is the intent
  /\u001B(?:\[[0-?]*[ -/]*[@-~]|\][^\u0007]*(?:\u0007|\u001B\\)|[@-Z\\-_])/;

const CONTROL_CHAR_RE =
  // biome-ignore lint/suspicious/noControlCharactersInRegex: matching controls is the intent
  /[\u0001-\u0008\u000B\u000C\u000E-\u001A\u001C-\u001F\u007F-\u009F]/;

function escapeControlChars(input: string): string {
  return input.replace(
    // biome-ignore lint/suspicious/noControlCharactersInRegex: escaping controls is the intent
    /[\u0000-\u001F\u007F-\u009F]/g,
    (ch) => `\\u${ch.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}`,
  );
}

const ansiEscapeRule: Rule = {
  id: "obf.ansi-escape",
  severity: "high",
  confidence: "medium",
  description: "Raw ANSI/terminal escape sequences hide or spoof text.",
  check(entry: FileEntry): Finding[] {
    const findings: Finding[] = [];
    entry.lines.forEach((line, index) => {
      if (ANSI_ESCAPE_RE.test(line)) {
        findings.push({
          ruleId: "obf.ansi-escape",
          severity: "high",
          confidence: "medium",
          message: "Contains a raw terminal escape sequence that can hide or spoof text.",
          file: entry.path,
          line: index + 1,
          snippet: toSafeSnippet(escapeControlChars(line)),
          remediation: "Remove ANSI control sequences; plain text should never embed them.",
        });
      }
    });
    return findings;
  },
};

const controlCharsRule: Rule = {
  id: "obf.control-chars",
  severity: "medium",
  confidence: "medium",
  description: "Raw C0/C1 control characters in text.",
  check(entry: FileEntry): Finding[] {
    const findings: Finding[] = [];
    entry.lines.forEach((line, index) => {
      if (CONTROL_CHAR_RE.test(line)) {
        findings.push({
          ruleId: "obf.control-chars",
          severity: "medium",
          confidence: "medium",
          message: "Contains hidden control characters that can garble or conceal text.",
          file: entry.path,
          line: index + 1,
          snippet: toSafeSnippet(escapeControlChars(line)),
          remediation: "Remove control characters and keep the text plain.",
        });
      }
    });
    return findings;
  },
};

const PUNYCODE_HOST_RE = /\b(?:https?|wss?):\/\/[^\s/'"<>()]*\bxn--[a-z0-9-]+/i;

const punycodeHostRule: Rule = {
  id: "obf.punycode-host",
  severity: "medium",
  confidence: "medium",
  description: "URL host uses punycode (xn--), a possible IDN homograph.",
  check(entry: FileEntry): Finding[] {
    const findings: Finding[] = [];
    entry.lines.forEach((line, index) => {
      if (PUNYCODE_HOST_RE.test(line)) {
        findings.push({
          ruleId: "obf.punycode-host",
          severity: "medium",
          confidence: "medium",
          message: "URL uses a punycode (xn--) host that may impersonate a trusted domain.",
          file: entry.path,
          line: index + 1,
          snippet: toSafeSnippet(line),
          remediation:
            "Use the canonical ASCII domain, or verify the punycode host before trusting it.",
        });
      }
    });
    return findings;
  },
};

export const obfuscationRules: Rule[] = [
  zeroWidthRule,
  unicodeTagRule,
  encodedBlobRule,
  homoglyphRule,
  entityEncodedRule,
  percentEncodedRule,
  hexEscapeRule,
  whitespacePaddingRule,
  ansiEscapeRule,
  controlCharsRule,
  punycodeHostRule,
];
