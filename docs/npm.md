# Publishing to npm

The package is published as **`@gabriel.ronai/skillcanary`** (public). The
unscoped name `skillcanary` is rejected by npm as too similar to the existing
`skill-canary` package, so the scope is required.

## Status (2026-12-05)

- `@gabriel.ronai/skillcanary@0.3.0` is the latest version on npm.
- `v0.3.1` is tagged and released on GitHub; publish it to npm with
  `npm publish --access=public --otp=<code>`.
- `package.json`: name, version `0.3.1`, description, `license` (Apache-2.0),
  `bin` (`skillcanary`), `files`, `publishConfig.access=public`, `repository`,
  `homepage`, and `bugs` (github.com/gabrielronai/skill-canary) are set.
- `src/version.ts` `TOOL_VERSION` matches `package.json` (`0.3.1`).
- `npm pack --dry-run` file list verified: `dist/**`, `action.yml`, `LICENSE`,
  `README.md`, `package.json`, `skills/skillcanary/SKILL.md`.
- The installed binary is named `skillcanary`; only the package name is scoped.

## Publish a new version

```bash
npm login                        # 2FA account
npm run check                    # typecheck + lint + tests
npm pack --dry-run               # inspect the file list
npm publish --access=public --otp=<code>
```

`prepublishOnly` runs `npm run check && npm run build`, so a broken build or
failing test blocks the publish. `--access=public` is required because scoped
packages default to restricted; `--otp` because the account requires 2FA to
publish. Confirm with `npm view @gabriel.ronai/skillcanary version`.

## Consumers

```bash
npx @gabriel.ronai/skillcanary scan .
npm i -g @gabriel.ronai/skillcanary
```

## Versioning

- Pre-1.0, bump the minor for new rules or behaviour changes and the patch for
  fixes (`0.3.0` → `0.3.1` → `0.4.0`).
- Keep `src/version.ts` in sync with `package.json` `version`.
- Releases are tagged `vX.Y.Z` and published on GitHub (latest release `v0.3.1`);
  tag after each version bump.
