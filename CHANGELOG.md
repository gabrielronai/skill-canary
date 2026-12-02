# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Ruleset changes (added/removed rules, severity changes) are called out
explicitly, since they can change whether a build passes.

## [Unreleased]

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

Ruleset change: **33 → 41 rules** (eight new detections). Not yet
published to npm.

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

Initial pre-release. Not yet published to npm.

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

[Unreleased]: https://github.com/gabrielronai/skill-canary/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/gabrielronai/skill-canary/releases/tag/v0.3.0
[0.2.0]: https://github.com/gabrielronai/skill-canary/releases/tag/v0.2.0
[0.1.0]: https://github.com/gabrielronai/skill-canary/releases/tag/v0.1.0
