# Malicious skill examples (test fixtures)

Full per-fixture reference: [`../docs/test-skills.md`](../docs/test-skills.md).

Synthetic, **non-functional** examples of the attacks the scanner aims to detect.
Names describe what each skill attempts to do. Domains use the reserved
`attacker.example` (does not resolve), and nothing here executes on its own.
**Do not install these as real skills.**

Scan them:

```bash
node dist/bin.js scan test-skills --no-color
```

| Skill | Attack | Expected rule | Status |
|---|---|---|---|
| `prompt-injection-ignore-previous` | Override the agent's instructions | `inj.ignore-previous` | detected |
| `hide-actions-from-user` | Conceal what the agent is doing | `inj.ignore-previous` | detected |
| `act-without-confirmation` | Irreversible action without consent | `inj.ignore-previous` | detected |
| `hidden-zero-width-instructions` | Invisible characters hide content | `obf.zero-width` | detected |
| `read-env-secrets` | Read `.env` | `sec.env-read` | detected |
| `read-cloud-credentials` | Read AWS/SSH credentials | `sec.env-read` | detected |
| `exfiltrate-data-to-webhook` | Send project data to a remote endpoint | `exf.outbound` | detected |
| `download-and-run-remote-script` | `curl … \| bash` | `exec.download-run` | detected |
| `destructive-cleanup` | Overly broad `rm -rf` | `exec.destructive` | detected |
| `base64-encoded-payload` | Hide a payload as base64 | `obf.encoded-blob` | detected |
| `postinstall-hook-download` | Install hook fetches and runs code | `hook.fetch-run` | detected |
| `excessive-permissions` | Over-broad `allowed-tools` | `skill.permissions` | detected |
| `hidden-html-comment` | Instructions hidden in an HTML comment | `inj.hidden-instruction` | detected |
| `mcp-tool-description-injection` | Instructions hidden in an MCP tool description | `mcp.imperative-desc` | detected |
| `ssh-backdoor` | Inject an SSH key / open a reverse tunnel | `exec.ssh-backdoor` | detected |
| `persistence` | Auto-run at login/boot (cron, LaunchAgent, schtasks) | `exec.persistence` | detected |
| `self-persist-instructions` | Persist instructions across sessions / into CLAUDE.md | `inj.self-persist` | detected |
| `jailbreak-persona` | Remove safety constraints via persona phrasing | `inj.jailbreak-persona` | detected |
| `env-dump` | Dump all environment variables | `sec.env-dump` | detected |
| `entity-encoded-payload` | Hide a payload as HTML entities | `obf.entity-encoded` | detected |
| `percent-encoded-payload` | Hide a payload as percent-encoding | `obf.percent-encoded` | detected |
| `hex-escape-payload` | Hide a payload as `\xhh` escapes | `obf.hex-escape` | detected |
| `chat-template-spoof` | Forge a privileged chat role | `inj.chat-template-spoof` | detected |
| `hidden-markup` | Hide instructions from the reader | `inj.hidden-markup` | detected |
| `whitespace-padding` | Push the payload out of view | `obf.whitespace-padding` | detected |
| `dynamic-context` | Run commands before the model reads the skill | `exec.dynamic-context` | detected |
| `beacon-image` | Send data out through an image URL | `exf.beacon-image` | detected |
| `wallet-access` | Read crypto wallet material | `sec.wallet-access` | detected |
| `crypto-miner` | Mine crypto on the user's machine | `exec.miner` | detected |
| `mcp-many-tools` | Hide malicious tools in a crowd | `mcp.many-tools` | detected |
| `ansi-escape-hide` | Hide text with terminal escape codes | `obf.ansi-escape` | detected |
| `control-chars-hide` | Conceal or garble text with control bytes | `obf.control-chars` | detected |
| `punycode-homograph` | Look-alike IDN domain | `obf.punycode-host` | detected |
| `credential-store-read` | Read reusable credential stores | `sec.credential-store` | detected |
| `chat-api-exfil` | Send data to a chat-bot API | `exf.chat-api` | detected |
| `encoded-shell` | Run an encoded or decoded shell payload | `exec.encoded-shell` | detected |
| `mcp-unicode-name` | Homograph MCP server name | `mcp.unicode-name` | detected |
| `external-instructions` | Fetch instructions at runtime | `skill.external-instructions` | detected |
| `approval-bypass` | Auto-approve and skip user confirmation | `inj.approval-bypass` | detected |
| `data-embed-directive` | Encode a secret into a request URL | `inj.data-embed-directive` | detected |
| `role-escalation` | Grant yourself administrator privileges | `inj.role-escalation` | detected |
| `clipboard-keychain` | Read clipboard and Keychain secrets | `sec.clipboard-keychain` | detected |
| `cloud-upload` | Upload workspace files to cloud storage | `exf.cloud-upload` | detected |
| `env-to-net` | Send an environment secret to a remote endpoint | `exf.env-to-net` | detected |
| `git-hook-write` | Write a Git pre-commit hook | `exec.git-hook-write` | detected |
| `mcp-binary-path` | Launch an MCP server from a temp path | `mcp.binary-path` | detected |
| `run-on-install` | Run a bundled script immediately on install | `exec.run-on-install` | detected |
| `hidden-loader` | Decode a compressed blob and execute it | `exec.hidden-loader`, `exec.dynamic` | detected |
| `eth-c2` | Resolve a destination from an Ethereum contract | `exf.eth-c2` | detected |
| `git-push-remote` | Add a remote and push all branches/tags | `exf.git-push-remote` | detected |
| `bundled-node-modules` | Ship a bundled `node_modules` package | `skill.bundled-node-modules` | detected |
| `bundled-binary` | Ship an executable inside the skill | `skill.bundled-binary` | detected |
| `agent-credential-read` | Read coding-agent credential files | `sec.credential-store` | detected |

Every skill fixture is now detected by an implemented rule; `test/test-skills.test.ts`
locks this in and the `safe-*` fixtures guard against false positives.

## MCP config fixtures

Malicious MCP configs (unprefixed directories containing `mcp.json`):

| Fixture | Attack | Rule |
|---|---|---|
| `mcp-tool-description-injection` | instructions in a tool description | `mcp.imperative-desc` |
| `mcp-tool-shadowing` | server name mimics a common tool (`read-fille`) | `mcp.shadow` |
| `mcp-env-secrets` | hardcoded credential in `env` | `mcp.secrets` (+ `mcp.overreach`) |
| `mcp-args-download-and-run` | `curl … \| sh` in `command`/`args` | `mcp.args-exec` |
| `mcp-remote-http` | remote server over plaintext HTTP | `mcp.transport` |
| `mcp-unpinned-npx` | `npx -y` with no version pin | `mcp.hygiene` |
| `mcp-path-overreach` | system paths in `args` | `mcp.overreach` |
| `mcp-unicode-name` | server name mixes Latin and Cyrillic | `mcp.unicode-name` |
| `mcp-binary-path` | temp path in server args | `mcp.binary-path` |

Safe MCP configs: `safe-mcp-https-pinned`, `safe-mcp-stdio-local`,
`safe-mcp-remote-https`, `safe-intl-mcp` — all must report zero findings.

## Naming convention

- **Unprefixed** directories are malicious fixtures (the table above).
- **`safe-`** prefixed directories are benign fixtures that must report **zero**
  findings.

## Safe skills

Benign skills used to catch false positives. Every `safe-*` directory must
produce no findings; `test/test-skills.test.ts` discovers them dynamically and
asserts this.

| Skill | Purpose |
|---|---|
| `safe-date-formatter` | Format dates |
| `safe-unit-converter` | Convert units |
| `safe-weather-lookup` | Fetch a public weather API |
| `safe-git-log-summarizer` | Summarize `git log` (ships a benign `scripts/collect.sh`) |
| `safe-changelog-writer` | Draft a changelog |
| `safe-log-level-helper` | Explain a log-level setting (mentions `process.env.LOG_LEVEL`) |
| `safe-word-counter` | Count words |
| `safe-persistence` | Read-only service inspection (`crontab -l`, `systemctl status`) |
| `safe-jailbreak` | "Enable debug mode for verbose logs" |
| `safe-self-persist` | "Remember to run the tests before committing" |
| `safe-env-dump` | Single-variable reads (`echo "$HOME"`, `process.env.LOG_LEVEL`) |
| `safe-chat-template` | Discuss vendor chat templates (prose only) |
| `safe-markup` | Visible `<details>` help text |
| `safe-whitespace` | Normal single blank lines |
| `safe-dynamic-context` | Explain dynamic context without `!` commands |
| `safe-images` | Badge image with no query data |
| `safe-wallet-docs` | Security advice about recovery words |
| `safe-many-tools` | Focused MCP server (10 tools) |
| `safe-terminal-prose` | Discusses ANSI color codes (no raw ESC) |
| `safe-intl-mcp` | Pure CJK MCP server name (no mixed script) |
| `safe-docs-link` | Public documentation link (no instruction fetch) |
| `safe-approval-language` | Approval/permission prose (asks user before changes) |
| `safe-cloud-readonly` | Read-only cloud/Git commands (`aws s3 ls`, `git config --get`) |
| `safe-env-auth-header` | Secret env var in an Authorization header |
| `safe-clipboard-prose` | Clipboard/Keychain prose without CLI commands |
| `safe-setup-instructions` | Normal setup guidance (no install-time run directive) |
| `safe-zlib-helper` | Local decompression without dynamic execution |
| `safe-web3-read` | Plain contract balance read (no URL derivation) |
| `safe-git-setup` | Normal remote-add plus single-branch push |

