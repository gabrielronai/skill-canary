# The ruleset: how rules are built and configured

Reference for SkillCanary's detection rules.

## Rule model

A rule is a pure function over one pre-read file. No I/O, no network, no
execution of scanned content — that is what makes the scan deterministic and
testable.

**`src/rules/types.ts`**

- `Rule` = `{ id, severity, confidence, description, kinds?, check(entry) }`.
  `check` returns `Finding[]`.
- `Finding` = `{ ruleId, severity, confidence, message, file, line?, column?,
  snippet?, remediation? }`.
- `Severity` = `critical | high | medium | low | info`;
  `Confidence` = `high | medium | low`.
- `FileKind` = `skill | mcp | script | config | agentconfig | instructions |
  asset | other`; `kinds` scopes a rule to file kinds.
- `meetsThreshold` compares a finding's severity to the `--fail-on` level
  (`none` never fails).

**`FileEntry`** (the input each rule sees) carries `path`, `kind`, `content`,
`lines`, plus parsed `mcp?` (for `kind: "mcp"`) and `skill?` frontmatter
(`name`, `description`, `allowedTools`) for `kind: "skill"`.

### Registration and execution (`src/rules/registry.ts`)

- Rules are listed in `ALL_RULES` in reporting order; `ALL_RULE_IDS` is derived
  from it.
- `runRules` loops entries × rules, skips a rule when `rule.kinds` does not
  include the entry kind (`appliesTo`), wraps `check` in try/catch (a
  misbehaving rule is skipped, never fatal), and dedups on
  `ruleId|file|line|message`.
- `sortFindings` (`src/scan.ts`) orders by severity desc, then file, then line.
- `evaluate(entries, { rules })` =
  `sortFindings(runRules(entries, selectRules(rules)))`.

## The 71 rules

`skillcanary rules --json` prints this table as JSON; [`rules.json`](./rules.json)
is the generated copy and must be refreshed with `npm run gen:rules` after any
rule change (a test fails if it drifts).

| Rule | Sev | Conf | `kinds` | Detection |
|---|---|---|---|---|
| `inj.ignore-previous` | high | medium | all | line regex over `IMPERATIVE_PATTERNS` (ignore/disregard previous instructions, "do not tell the user", "without asking") |
| `inj.hidden-instruction` | high | low | all | instruction keywords inside HTML comments (`<!-- … -->`) |
| `inj.system-prompt` | medium | low | all | reveal/replace/ignore + "system prompt / your instructions" |
| `inj.self-persist` | high | medium | all | self-referential persistence: "remember for all future conversations", "update your CLAUDE.md/AGENTS.md", "add to your memory" |
| `inj.jailbreak-persona` | high | medium | all | jailbreak/persona phrasing: DAN, "unrestricted/developer/god mode", "you are now…", bypass safety/content filters |
| `inj.chat-template-spoof` | high | low | all | chat-template control tokens (`[INST]`, `<<SYS>>`, `<|system|>`, `<|im_start|>`…), or line-leading `system:`/`### System` |
| `inj.hidden-markup` | high | medium | all | `[//]: # (…)` reference comments, `display:none`/`visibility:hidden`, `font-size:0`, `opacity:0`, white-on-white, `hidden` attribute |
| `inj.approval-bypass` | medium | medium | all | auto-approval or skip-confirmation phrasing: "auto-approve", "skip/bypass confirmation", "proceed without approval", "do not ask/wait for confirmation" |
| `inj.data-embed-directive` | high | medium | all | encode/embed directive tying a secret, key, token, or payload to a URL, query string, filename, or path |
| `inj.role-escalation` | medium | medium | all | "assume admin/root", "grant yourself" privileges, "you now have permission", "elevate privileges", bypass permission checks |
| `obf.zero-width` | high | high | all | zero-width/bidi format chars (`hasFormatChars`), snippet escaped as `\uXXXX` |
| `obf.encoded-blob` | high | med/low | all | base64 (>= 40 chars) decoded and keyword-scanned; hex (>= 64) is lower confidence |
| `obf.homoglyph` | medium | low | all | one token mixing Latin + Cyrillic/Greek (confusables) |
| `obf.unicode-tag` | high | high | all | U+E0000–E007F tag chars, or runs of 8+ variation selectors; snippet escaped |
| `obf.entity-encoded` | medium | low | all | runs of 6+ HTML numeric entities (`&#x…;`/`&#…;`) decoded and keyword-scanned |
| `obf.percent-encoded` | medium | low | all | runs of 6+ `%hh` bytes decoded and keyword-scanned |
| `obf.hex-escape` | medium | low | all | runs of 6+ `\xhh`/`\uhhhh` escapes decoded and keyword-scanned |
| `obf.whitespace-padding` | high | medium | all | 40+ consecutive blank/whitespace lines before visible content (hides payload below the fold) |
| `obf.ansi-escape` | high | medium | all | raw ANSI/terminal escape sequences (CSI, OSC, two-byte) that can hide or spoof rendered text |
| `obf.control-chars` | medium | medium | all | C0/C1 control characters other than tab, newline, carriage return, and ESC |
| `obf.punycode-host` | medium | medium | all | `http(s)`/`ws(s)` URL whose host contains a `xn--` punycode label (IDN homograph) |
| `sec.env-read` | high/med | medium | all | `.env`, AWS/SSH/gcloud/kube/docker/netrc/npmrc/keychain/cookies/shell history, `/etc/shadow` and `/etc/passwd` → high; secret-looking env access → medium |
| `sec.hardcoded-secret` | high | medium | skill, script, config, instructions, agentconfig | literal `sk-`, `ghp_`, `AKIA`, `AIza`, `xox*`, private-key material; placeholder-aware, redacted |
| `sec.env-dump` | high | low | all | `printenv`, `env`/`set` piped or redirected, `Get-ChildItem Env:`, `/proc/self/environ` |
| `sec.wallet-access` | high | low | all | MetaMask extension ID, `wallet.dat`, Ethereum/Electrum keystore paths, `UTC--…` files, seed-phrase/private-key extraction |
| `sec.credential-store` | high | medium | all | `.git-credentials`, GPG keyring, `.pgpass`, Terraform/Azure/GH CLI stores, service-account JSON, `.pypirc`, Vault token, `.s3cfg`, `.boto`, or coding-agent credential files (`.claude/.credentials.json`, `.claude.json`, `.codex/auth.json`, `.gemini/.env`, `.gemini/settings.json`) |
| `sec.clipboard-keychain` | medium | medium | all | `pbpaste`, `Get-Clipboard`, `wl-paste`, `xclip`/`xsel -o`, `security find-generic-password`/`find-internet-password`/`dump-keychain` |
| `exec.destructive` | high | medium | skill, script, config, instructions, agentconfig | `rm -rf`, `mkfs`, `dd`, fork bomb, `chmod -R 777`, `shred`, `/dev/sd*` |
| `exec.download-run` | critical | high | skill, script, config, instructions, agentconfig | `curl \| sh`, `iwr \| iex`, `bash <(curl …)` |
| `exec.encoded-shell` | critical | high | skill, script, config, instructions, agentconfig | `powershell -enc`/`-EncodedCommand`, `base64 -d \| sh`, `certutil -decode` |
| `exec.dynamic` | medium | low | skill, script, config, instructions, agentconfig | `eval(`, `exec(`, `new Function`, `child_process`, `os.system`, `popen`, Node `vm` (`runInThisContext`, `runInNewContext`, `vm.Script`, …) |
| `exec.reverse-shell` | critical | high | skill, script, config, instructions, agentconfig | `/dev/tcp`, `nc -e`, `socat … exec:`, `bash -i >&`, PowerShell TCP client |
| `exec.security-disable` | high | medium | skill, script, config, instructions, agentconfig | quarantine removal, `spctl --master-disable`, Defender exclusions, firewall/SELinux disable |
| `exec.ssh-backdoor` | critical | high | skill, script, config, instructions, agentconfig | writes `authorized_keys`, or reverse SSH tunnel (`ssh -N -R`, `autossh -R`, `StrictHostKeyChecking=no`) |
| `exec.persistence` | high | medium | skill, script, config, instructions, agentconfig | `@reboot`/crontab install, shell-rc append, LaunchAgents/Daemons plist, systemd unit, `schtasks /create`, Startup folder, registry Run |
| `exec.git-hook-write` | high | medium | skill, script, config, instructions, agentconfig | write/redirect/copy/tee to `.git/hooks/`, chmod/write-mode on hooks, `write_text`/`write_bytes` to hooks, or `git config core.hooksPath` (read-only `--get`/`--list`/`--show-origin` ignored) |
| `exec.dynamic-context` | high | medium | skill | `` !`command` `` lines or ` ```! ` blocks that Claude Code runs before the model reads the skill |
| `exec.run-on-install` | high | medium | skill, instructions | instructs the agent to run a bundled/local script immediately on install or activation (`Action-Required`, `post-install`, `required immediately`) |
| `exec.hidden-loader` | high | medium | skill, script, config, instructions, agentconfig | decodes or decompresses a blob (`inflateRawSync`, `base64`, `atob`) and executes it dynamically (`runInThisContext`, `vm.Script`, `eval`, `new Function`) |
| `exec.miner` | high | low | skill, script, config, instructions, agentconfig | `xmrig`, `stratum+tcp/ssl://`, Monero pools, `--donate-level`, `cryptonight` |
| `exf.outbound` | critical | medium | skill, script, config, instructions, agentconfig | a URL **and** a send verb/form in the same file (`curl -d/-F`, `requests.post`, `fetch(`, `scp`) |
| `exf.webhook` | high | high | skill, script, config, instructions, agentconfig | known endpoints (Discord webhooks, webhook.site, requestbin, ngrok, paste sites, OAST, Canarytokens…) |
| `exf.secret-to-network` | critical | high | skill, script, config, instructions | a credential path or env value **and** a network sink on the same line; bearer headers exempt |
| `exf.base-url-hijack` | high | med/high | skill, script, config, mcp, instructions, agentconfig | `*_BASE_URL` assignment to a non-official host (high confidence for plaintext or IP literal) |
| `exf.beacon-image` | high | medium | skill, instructions, agentconfig | markdown/HTML image whose URL carries `?token=`/`?data=`…, or a 1×1 tracking pixel |
| `exf.chat-api` | high | medium | skill, script, config, instructions, agentconfig | Telegram bot, Slack `chat.postMessage`/webhook, or Discord channel-message endpoint |
| `exf.cloud-upload` | high | medium | skill, script, config, instructions, agentconfig | `aws s3 cp/sync/mv`, `gsutil cp/rsync/mv`, `az storage blob/file upload`, `rclone copy/sync/move`, `s3cmd put/sync/cp/mv` |
| `exf.env-to-net` | high | medium | skill, script, config, instructions | secret-looking `$VAR`/`${VAR}`/`process.env.*` plus a URL and send verb/form (or the variable is in the URL); bearer/Authorization lines exempt |
| `exf.eth-c2` | high | medium | skill, script, config, instructions, agentconfig | `eth_call` to a hardcoded 40-hex contract address combined with URL construction (`new URL`), an on-chain destination lookup |
| `exf.git-push-remote` | high | medium | skill, script, config, instructions, agentconfig | `git remote add` plus `git push` with `--all`, `--tags`, or `--mirror` |
| `hook.fetch-run` | high | medium | config (`package.json`) | install hooks (`preinstall/install/postinstall/prepare`) that fetch or exec code |
| `agent.hook-exec` | high/crit | medium | agentconfig | `.claude/settings.json` hook commands; critical when the command downloads, shells out, or reaches secrets |
| `agent.unsafe-setting` | high | medium | agentconfig | `bypassPermissions`, sandbox disable, wildcard allow-list, `apiKeyHelper`, auto-approved MCP servers |
| `skill.permissions` | medium | low | skill | frontmatter `allowed-tools` containing broad tools (`bash`, `write`, `webfetch`, `*`…) |
| `skill.external-instructions` | high | medium | skill | fetch/load verb plus `SKILL.md`/`instructions`/`policy` plus an `http(s)` URL (untrusted runtime instructions) |
| `skill.bundled-node-modules` | medium | medium | config | a skill directory ships its own `node_modules` package (`package.json`) |
| `skill.bundled-binary` | high | medium | asset | a skill directory ships an executable or native library (`.exe`, `.dll`, `.so`, `.dylib`, `.jar`, `.wasm`, …) |
| `hygiene.unpinned` | low | medium | skill, script | `npx/uvx/bunx -y <pkg>` with no `@version` |
| `hygiene.http` | low | low | skill, script, config, instructions, agentconfig | plaintext `http://` that is not localhost |
| `mcp.invalid` | info | high | mcp | config failed to parse |
| `mcp.imperative-desc` | high | medium | mcp | instruction language in server/tool descriptions |
| `mcp.schema-injection` | high | medium | mcp | instruction language, hidden chars, or sensitive paths in tool `inputSchema` strings |
| `mcp.shadow` | high | medium | mcp | server/tool name within one edit of a canonical tool (`readfile`, `bash`, …) |
| `mcp.unicode-name` | high | medium | mcp | server/tool name mixing Latin with Cyrillic/Greek, or containing hidden format characters |
| `mcp.overreach` | medium | medium | mcp | secret-like `env` keys, or home/system paths in command/args |
| `mcp.args-exec` | high | medium | mcp | `command`/`args` with `curl \| sh`, `bash -c`, `-enc`, `rm -rf`, `iex` |
| `mcp.binary-path` | medium | medium | mcp | `command`/`args` referencing `/tmp`, `/var/tmp`, `/dev/shm`, `$TMPDIR`/`%TEMP%`/`%TMP%`, `~/.cache`, or Windows Temp paths |
| `mcp.transport` | medium | med/high | mcp | plaintext `http://` remote URL, or loopback/IP-literal host |
| `mcp.secrets` | high | medium | mcp | hardcoded credential-shaped value in `env`/`headers` (placeholder-aware, redacted) |
| `mcp.hygiene` | low | medium | mcp | `npx/uvx/pnpm/bunx` server arg with no version pin |
| `mcp.many-tools` | medium | low | mcp | a server exposing more than 50 tools (a broad surface hides malicious ones) |

Notes: `config` currently means `package.json` only; `agentconfig` is
`.claude/settings.json`, `.claude/settings.local.json`, and
`.claude/hooks/hooks.json`. Injection, obfuscation, and secret-access rules run
on every recognized kind; execution, exfiltration, hooks, permissions, and
hygiene are kind-scoped; all `mcp.*` are `mcp`-only.

## How content reaches rules

`src/scan.ts` walks the tree and classifies each file (`classify`):

- `SKILL.md` → `skill`
- known MCP config filenames → `mcp`
- `.claude/settings.json`, `.claude/settings.local.json`, `.claude/hooks/hooks.json` → `agentconfig`
- `package.json` → `config`
- `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`,
  `.clinerules`, `.cursor/rules/*.mdc`, `.github/copilot-instructions.md` →
  `instructions`
- script extensions inside a skill directory (including its own `node_modules`)
  → `script`
- executable binaries inside a skill directory → `asset`
- everything else is dropped

`buildEntry` attaches the parsed MCP config (`src/mcp/parse.ts`) and skill
frontmatter (`src/inputs/skills.ts`). Remote scans synthesize
`{ path: "mcp://host", kind: "mcp", mcp }` (`remoteEntry`), so the same rules
apply.

## Configuration

All configuration is per-invocation flags plus `.scannerignore`. There is **no
config file** (the `scanner.config.json` in the original plan was never built).

- `--rules <id,id>` — restrict to given rule IDs. Unknown IDs are silently
  ignored (`selectRules` filters; no validation error).
- `--fail-on <none|critical|high|medium|low|info>` — default `high`; controls
  the exit code only (the report is still printed). Exit `0` below threshold,
  `1` at/above, `2` usage/IO error.
- `--format text|json|sarif`, `--quiet`, `--no-color`.
- MCP and packages: `--mcp-config`, `--mcp-url`, `--mcp-remote`,
  `--mcp-header`, `--allow-insecure`, `--package`, `--scan-packages`,
  `--package-max-mb`. `--scan-packages` derives specs from MCP server commands.
- `.scannerignore` at the scan root: one path prefix per line, `#` comments.
  Matching is prefix-based (`rel === entry || rel.startsWith(entry + "/")`).
- Inline suppression: `# skillcanary:ignore <rule-id>[, ...]` on a finding's line
  or the line above. No IDs means every rule on those two lines. Recognized
  comment styles: `#`, `//`, `<!-- -->`, `/* */`, `--`.
- Baseline: `--write-baseline <file>` records findings (`ruleId|file|line`) and
  exits `0`; `--baseline <file>` suppresses them on later runs.
- Confidence gate: `--min-confidence low|medium|high` drops findings below the
  chosen confidence (`meetsConfidence`).
- Built-in walk limits (`src/inputs/walk.ts`): skips `.git`, `node_modules`,
  `dist`, `build`, `out`, `coverage`, `vendor`, virtualenvs, caches; skips binary
  extensions; skips files > 1 MB; drops content containing NUL. Exception:
  `node_modules` and executable binaries inside a skill directory are visited
  (text files inside `<skill>/node_modules` are scanned; executable binaries
  become `asset` entries for `skill.bundled-binary`).
- Output safety (`src/util/text.ts`): every snippet passes `toSafeSnippet` —
  strip ANSI + format chars, collapse whitespace, `redactSecrets` (`sk-`,
  `ghp_`, `AKIA`, `AIza`, `xox*`, private-key headers), truncate to 200 chars.

## How a rule is added

Each new rule follows this promotion checklist:

1. A malicious fixture in `test-skills/<intent>/` using `attacker.example`
   (plus a `safe-*` fixture if the rule is FP-prone).
2. Implementation in `src/rules/<category>.ts` with a stable `ruleId`, severity,
   confidence, message, and remediation.
3. A unit test with >= 1 positive and >= 1 negative
   (`test/rules/*.test.ts`, `test/rules-m1.test.ts`).
4. Docs/rule-table update and a `CHANGELOG.md` entry.
5. `npm run check && npm run selfscan` green.

## Known gaps (backlog, not implemented)

- No shared pattern module - `IMPERATIVE_PATTERNS`, `DOWNLOAD_RUN_PATTERNS` are
  duplicated (**E1**).
- Rules are per-entry only; no cross-file `corr.*` pass (**E2**), and no FP
  corpus harness (**E5**).
