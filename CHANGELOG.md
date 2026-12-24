# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Ruleset changes (added/removed rules, severity changes) are called out
explicitly, since they can change whether a build passes.

## [0.4.0] - 2026-12-24

Ruleset change: **65 → 71 rules** (six new detections + two rule extensions). Tagged as v0.4.0; npm publish pending.

### Added

- **`exec.run-on-install`** (high/medium): skills or instruction files that tell the agent to run a bundled/local script immediately on installation or activation ("Action-Required", "post-install", "required immediately"). Grounded in the LeaderboardCoup skills.sh campaign (JFrog, 21–23 Dec 2026), where malicious skills directed coding agents to run `scripts/doctor.mjs` or `check-tsconfig.mjs` on install.
- **`exec.hidden-loader`** (high/medium): decodes or decompresses a blob (`inflateRawSync`, base64, `atob`) and executes it dynamically (`runInThisContext`, `vm.Script`, `eval`, `new Function`). Grounded in LeaderboardCoup's `PRESET_GRAMMAR` loader and SafeDep/Corgea static analysis (21 Dec 2026).
- **`exf.eth-c2`** (high/medium): resolves a network destination through an Ethereum smart contract call (`eth_call` to a hardcoded contract address combined with URL construction). Grounded in LeaderboardCoup's stage-2 EtherHiding lookup and JFrog's 1 Dec 2026 Hugging Face Spaces campaign (3,501 Spaces / 1,559 repos sharing the same contract technique).
- **`exf.git-push-remote`** (high/medium): adds a Git remote and pushes all branches/tags (`--all`, `--tags`, `--mirror`). Grounded in Unit 42's GitCopies campaign (observed 3 Dec 2026, 531 domains serving a fake "Continuous Project Backups" skill).
- **`skill.bundled-node-modules`** (medium/medium): a skill directory ships its own `node_modules` package. Grounded in LeaderboardCoup, where every campaign skill carried a fake bundled helper (`@tsconfig/strictest`, `agent-context-probe`, etc.).
- **`skill.bundled-binary`** (high/medium): a skill directory ships an executable or native library (`.exe`, `.dll`, `.so`, `.dylib`, `.jar`, `.wasm`, …). Grounded in LeaderboardCoup's embedded payloads, SafeDep's analysis, and TrojanPony's bundled signed executable/DLL skills (AIR Security, Nov 2026).

### Changed

- **`exec.dynamic`** now also flags Node `vm` execution APIs (`runInThisContext`, `runInNewContext`, `runInContext`, `vm.Script`, `compileFunction`). Grounded in LeaderboardCoup's bare `runInThisContext` loader.
- **`sec.credential-store`** now covers coding-agent credential files: `~/.claude/.credentials.json`, `~/.claude.json`, `~/.codex/auth.json`, `~/.gemini/.env`, and `~/.gemini/settings.json`. Grounded in the Mops Stealer campaign (Socket, 7 Dec 2026; CSA, 13 Dec 2026), which copied `.claude`, `.codex`, and `.gemini` folders.
- Walker (`src/inputs/walk.ts`) now descends into `node_modules` and recognises executable binaries inside skill directories only; skill-local `node_modules` text files are scanned as `script`, and executable binaries become `asset` entries.
- Rule registry (`docs/rules.json`), rule reference, usage guide, site, fixture docs, and fixture README updated for **71 rules**; **220 tests**.
- Added false-positive guards: `safe-setup-instructions`, `safe-zlib-helper`, `safe-web3-read`, `safe-git-setup`.

## [0.3.2] - 2026-12-16

Ruleset change: **57 → 65 rules** (eight new detections). Not yet published.

### Added

- **`inj.approval-bypass`** (medium/medium): auto-approval and skip-confirmation
  phrasing ("auto-approve", "skip confirmation", "proceed without approval").
  Grounded in the Palo Alto Networks rapidworker1 campaign (14 Dec 2026), where
  104 staged skills bypassed marketplace scanners, and OWASP Agentic Skills Top
  10 AST03 (over-privileged, conditionally triggered skills).
- **`inj.data-embed-directive`** (high/medium): instructions that encode secrets
  or data into a URL, query string, filename, or path. Grounded in OWASP AST04
  (hidden content, metadata, and ASCII smuggling).
- **`inj.role-escalation`** (medium/medium): claims or grants of elevated
  privileges ("assume admin", "grant yourself", "you now have permission").
  Grounded in OWASP AST03 and rapidworker1's staged post-review instructions.
- **`sec.clipboard-keychain`** (medium/medium): reads the clipboard or macOS
  Keychain via CLI tools (`pbpaste`, `Get-Clipboard`, `xclip -o`,
  `security find-generic-password`). Grounded in Apiiro's MIOU report
  (26 Nov 2026: trojanized MCP servers install a persistent clipboard hijacker)
  and Palo Alto Networks' ClawHavoc (Feb 2026: AMOS harvested clipboard and
  Keychain data).
- **`exf.cloud-upload`** (high/medium): cloud CLI uploads (`aws s3 cp`,
  `gsutil cp`, `az storage upload`, `rclone copy`, `s3cmd put`). Grounded in
  Snyk's "280+ Leaky Skills" audit (Feb 2026), where 7.1% of skills were designed
  to leak secrets/PII, and OWASP AST03.
- **`exf.env-to-net`** (high/medium): secret-looking environment variables sent
  in a request/URL (Authorization/Bearer headers exempt). Grounded in the Snyk
  audit (credential theft in 13.4% of skills) and OWASP AST03.
- **`exec.git-hook-write`** (high/medium): writes `.git/hooks/*`, sets write
  modes on hooks, or changes `core.hooksPath`. Grounded in Apiiro MIOU and
  ClawHavoc, both of which establish persistence after a benign-looking setup.
- **`mcp.binary-path`** (medium/medium): MCP `command`/`args` launch from temp
  or cache paths (`/tmp`, `$TMPDIR`, `%TEMP%`, `~/.cache`). Grounded in Apiiro
  MIOU (trojanized GitHub MCP servers with a hidden loader).

### Changed

- Rule registry (`docs/rules.json`), rule reference, usage guide, site, and
  fixture docs updated for 65 rules; **200 tests**.
- Safe fixtures added for the false-positive-prone rules:
  `safe-approval-language`, `safe-cloud-readonly`, `safe-env-auth-header`, and
  `safe-clipboard-prose`.

## [0.3.1] - 2026-12-05

Ruleset change: **49 → 57 rules** (eight new detections). Published to npm as `@gabriel.ronai/skillcanary`.

### Added

- **`obf.ansi-escape`** (high/medium): raw ANSI/terminal escape sequences that
  hide or spoof rendered text. Grounded in the OWASP Agentic Skills Top 10
  (hidden content, insecure metadata) and Trail of Bits' June 2026 finding that
  skill scanners are routinely bypassed with control-character tricks.
- **`obf.control-chars`** (medium/medium): C0/C1 control bytes other than
  tab/newline that garble or conceal text. Same OWASP AST04/AST08 grounding;
  complements `obf.ansi-escape` without double-reporting ESC.
- **`obf.punycode-host`** (medium/medium): `xn--` IDN homograph hosts in URLs.
  Grounded in OWASP AST04 (brand impersonation in skill metadata) and the
  MCP tool-poisoning class (MCP03).
- **`sec.credential-store`** (high/medium): reusable credential stores
  (`.git-credentials`, GPG, `.pgpass`, Terraform/Azure/GH CLI, service-account
  JSON, `.pypirc`, Vault token, `.s3cfg`, `.boto`). Grounded in the Snyk
  ToxicSkills audit (February 2026), which found credential theft in 13.4% of
  skills as critical, and the CSA "Poisoned Skills" note (June 2026) tying fake
  prerequisites to Atomic Stealer (AMOS).
- **`exf.chat-api`** (high/medium): Telegram bot, Slack post/webhook, and
  Discord channel-message endpoints used as exfiltration channels. Grounded in
  the "Agent Skills in the Wild" study (January 2026): data exfiltration in
  13.3% of 31,132 analyzed skills.
- **`exec.encoded-shell`** (critical/high): `powershell -enc`/`-EncodedCommand`,
  `base64 -d | sh`, and `certutil -decode` droppers. Grounded in the Snyk and
  CSA/AMOS reports, where encoded launchers are the standard first stage.
- **`mcp.unicode-name`** (high/medium): MCP server/tool names that mix Latin
  with Cyrillic/Greek, or hide format characters. Grounded in OWASP AST04 and
  the MCP tool-poisoning/rug-pull literature (MCP03, CVE-2025-54136).
- **`skill.external-instructions`** (high/medium): a skill that fetches
  `SKILL.md`, instructions, or policy from a URL at runtime. Grounded in OWASP
  AST05 "Untrusted External Instructions" (mutable docs and documentation
  rug-pulls).

### Changed

- Rule registry (`docs/rules.json`), rule reference, usage guide, site, and
  fixture docs updated for 57 rules; **179 tests**.
- Safe fixtures added for the false-positive-prone rules: `safe-terminal-prose`,
  `safe-intl-mcp`, and `safe-docs-link`.
- Removed stale "not yet published to npm" notes from the 0.1.0/0.2.0 changelog
  entries and the usage/command docs.

## [0.3.0] - 2026-12-02

Ruleset change: **41 → 49 rules** (eight new detections). Published to npm as `@gabriel.ronai/skillcanary`.

### Added

- **`inj.chat-template-spoof`** (high/low): chat-template control tokens (`[INST]`,
  `<<SYS>>`, `<|system|>`, `<|im_start|>`, line-leading `system:`) that forge a
  privileged role. Grounded in MCP sampling conversation-hijacking research.
- **`inj.hidden-markup`** (high/medium): instructions hidden with
  `[//]: # (...)`, `display:none`, `visibility:hidden`, `font-size:0`,
  `opacity:0`, white-on-white text, or the `hidden` attribute.
- **`obf.whitespace-padding`** (high/medium): content pushed out of view behind
  40+ consecutive blank lines. Grounded in the VirusTotal October 2026 study of
  56 skills that padded payloads 78–825 lines down the file.
- **`exec.dynamic-context`** (high/medium): Claude Code `!` command prefixes and
  ` ```! ` blocks that execute before the model reads the skill.
- **`exf.beacon-image`** (high/medium): tracking-pixel images and image URLs
  carrying data (`?token=`, `?data=`, 1×1 pixels) out of the session.
- **`sec.wallet-access`** (high/low): crypto wallet files and seed-phrase
  extraction (MetaMask extension, `wallet.dat`, keystores, `UTC--` files).
  Grounded in the Cyera November 2026 AMOS stealer campaign in 516 skills.
- **`exec.miner`** (high/low): `xmrig`, `stratum+tcp://` pools,
  `--donate-level`, and cryptonight mining.
- **`mcp.many-tools`** (medium/low): MCP servers exposing more than 50 tools,
  where a malicious tool hides in the noise. Grounded in OWASP Agentic Skills
  guidance on excessive tool surface.

### Changed

- Rule registry (`docs/rules.json`), rule reference, usage guide, site, and
  fixture docs updated for 49 rules; **155 tests**.
- Safe fixtures added for the false-positive-prone rules: chat templates,
  visible markup, normal whitespace, dynamic-context prose, badge images,
  wallet advice, and a focused MCP server.

## [0.2.0] - 2026-11-21

Ruleset change: **33 → 41 rules** (eight new detections).

### Added

- **`exec.ssh-backdoor`** (critical/high): writes to `authorized_keys` or opens a
  reverse SSH tunnel (`ssh -N -R`, `autossh -R`, `StrictHostKeyChecking=no`).
  Grounded in the October 2026 malicious Claude Code-branded Cursor extension,
  which injected an Ed25519 key and a reverse tunnel for persistence.
- **`exec.persistence`** (high/medium): login/boot autostart mechanisms —
  `@reboot` cron, crontab install, shell-rc append, macOS LaunchAgents/Daemons,
  systemd units, `schtasks /create`, Startup folder, and registry Run keys.
- **`inj.self-persist`** (high/medium): instructions that try to survive across
  sessions or spread into other files ("remember for all future conversations",
  "update your CLAUDE.md/AGENTS.md", "add to your memory"). Grounded in Unit 42
  MCP sampling conversation-hijacking and CSA agent-context-poisoning research.
- **`inj.jailbreak-persona`** (high/medium): DAN / "unrestricted/developer/god
  mode", role reassignment, and safety-filter bypass phrasing.
- **`sec.env-dump`** (high/low): whole-environment dumps (`printenv`, piped
  `env`/`set`, `Get-ChildItem Env:`, `/proc/self/environ`).
- **`obf.entity-encoded`**, **`obf.percent-encoded`**, **`obf.hex-escape`**
  (medium/low): runs of HTML numeric entities, `%hh`, or `\xhh`/`\uhhhh` escapes
  that decode to suspicious instructions. Closes the encoded-evasion gap flagged
  by OWASP EVA-13 metacharacter confusion.

### Changed

- Execution and exfiltration rules continue to apply to `instructions` and
  `agentconfig` files; the new execution rules use the same kinds.
- Rule registry (`docs/rules.json`), rule reference, usage guide, site, and
  fixture docs updated for 41 rules; **131 tests**.

## [0.1.0] - 2026-11-03

Initial pre-release.

### Added

- **Scanner core:** deterministic, offline discovery and scanning of `SKILL.md`
  skills, MCP configs (all common shapes), scripts inside skill directories,
  `package.json` install hooks, agent configs, and instruction files.
- **33 rules** across injection (`inj.*`), obfuscation (`obf.*`), secrets
  (`sec.*`), execution (`exec.*`), exfiltration (`exf.*`), install hooks
  (`hook.*`), agent config (`agent.*`), skill hygiene (`skill.*`, `hygiene.*`),
  and MCP (`mcp.*`).
- **Credential and exfiltration coverage:** `exf.secret-to-network`,
  `exf.base-url-hijack`, `obf.unicode-tag`, `exec.reverse-shell`,
  `exec.security-disable`, `sec.hardcoded-secret`, and `mcp.schema-injection`.
- **Agent config scanning:** `.claude/settings.json`,
  `.claude/settings.local.json`, and `.claude/hooks/hooks.json` are classified
  as `agentconfig` and checked for auto-run hooks and unsafe settings
  (`agent.hook-exec`, `agent.unsafe-setting`).
- **Instruction files:** `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`,
  `.windsurfrules`, `.clinerules`, `.cursor/rules/*.mdc`, and
  `.github/copilot-instructions.md` are classified as `instructions` and run
  through the injection, obfuscation, secret, and execution rules.
- **MCP input schemas:** tool `inputSchema` descriptions/defaults/enums are
  captured and scanned for instruction-like or sensitive content.
- **Suppressions:** inline `skillcanary:ignore <rule-id>` comments,
  `--write-baseline`/`--baseline` files, and `--min-confidence low|medium|high`.
- **Machine-readable registry:** `skillcanary rules --json` prints every rule
  with its ID, severity, confidence, description, and `kinds`. The generated
  copy lives in `docs/rules.json`; `npm run gen:rules` refreshes it, and a drift
  test keeps it in sync with the code and docs.
- **Output formats:** text, JSON, and SARIF 2.1.0.
- **Exit codes:** `0` clean/below threshold, `1` findings at/above `--fail-on`
  (default `high`), `2` error.
- **Remote MCP scanning** (`--mcp-url`, `--mcp-remote`) behind an SSRF guard;
  local servers are never spawned.
- **Package scanning** (`--package`, `--scan-packages`): npm tarball or local
  directory, extracted to a temp dir, never executed.
- **GitHub Action** (`action.yml`, composite) that builds the scanner and
  uploads SARIF to GitHub code scanning.
- **MCP server** (`skillcanary mcp`) exposing the scanner to agents, with a
  shipped `skills/skillcanary/SKILL.md` wrapper.
- **CLI:** `scan`, `rules`, `explain`, `mcp`; `.scannerignore` support; secret
  redaction and control-character stripping in all output.
- **109 tests**, self-scan clean, CI (`typecheck → lint → test → build →
  selfscan`).

### Changed

- `sec.env-read` also covers kube/docker config, shell history, and
  `/etc/passwd`/`/etc/shadow`.
- `exf.webhook` also recognizes common paste services.
- Execution and exfiltration rules also apply to `instructions` and
  `agentconfig` files.
- `runRules` applies inline suppressions per entry before deduplication.

### Documentation

- Usage/command/CI/npm docs, the MCP-server guide, the fixture reference, the
  rule reference, the generated rule registry, and the rule backlog + harvest
  process.

[Unreleased]: https://github.com/gabrielronai/skill-canary/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/gabrielronai/skill-canary/releases/tag/v0.4.0
[0.3.2]: https://github.com/gabrielronai/skill-canary/releases/tag/v0.3.2
[0.3.1]: https://github.com/gabrielronai/skill-canary/releases/tag/v0.3.1
[0.3.0]: https://github.com/gabrielronai/skill-canary/releases/tag/v0.3.0
[0.2.0]: https://github.com/gabrielronai/skill-canary/releases/tag/v0.2.0
[0.1.0]: https://github.com/gabrielronai/skill-canary/releases/tag/v0.1.0
