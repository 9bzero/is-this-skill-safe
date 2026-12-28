# Is This Skill Safe — VS Code extension

Scans `SKILL.md` and agent instruction files (`AGENTS.md`, `CLAUDE.md`,
`GEMINI.md`) with [is-this-skill-safe](https://github.com/9bzero/is-this-skill-safe)
and shows findings as editor diagnostics: prompt injection, secret
harvesting, exfiltration, hidden Unicode and BiDi/RTL deception, in
English and Arabic. The scan runs locally through the CLI; nothing from
your workspace is uploaded.

**Status: prepared for the VS Code Marketplace, not published yet.** The
`publisher` field in `package.json` is the placeholder `s` and must be
replaced with the real Marketplace publisher ID before publishing (see
`docs/DISTRIBUTION.md` in the repository for the exact steps). Until
then, run it from source or install a locally packaged `.vsix`.

## Commands

- **Is This Skill Safe: Scan Current File** — scan the active editor and
  show findings as diagnostics.
- **Is This Skill Safe: Scan Workspace Skills** — scan every `SKILL.md`,
  `AGENTS.md`, `CLAUDE.md`, and `GEMINI.md` in the workspace
  (`node_modules` excluded).

Saving a skill or instruction file also triggers a scan, unless you turn
it off (below). The extension activates when the workspace contains one
of those files, or when you run one of the commands.

## Settings

- `isThisSkillSafe.cliPath` — path to a local checkout's `src/cli.js`.
  Empty (the default) runs `npx --yes is-this-skill-safe`, which needs
  Node.js and, on first run, network access to fetch the package from
  npm. Pointing it at a local checkout avoids both.
- `isThisSkillSafe.scanOnSave` — scan on save (default `true`).

## Requirements and limits

- Node.js 18 or newer on the machine running VS Code.
- The extension is disabled in untrusted and virtual workspaces, because
  scanning runs the CLI as a local process.
- Diagnostics point at the reported line; the scanner is a static check,
  not a guarantee that a skill is safe.

## Run from source

1. Open this folder (`editors/vscode`) in VS Code.
2. Press `F5` to launch an Extension Development Host.
3. Open a workspace containing a `SKILL.md`, save it, or run one of the
   commands above from the Command Palette.

## Package a .vsix

```bash
npx @vscode/vsce package
```

Packaging runs `tools/make-icon.mjs` first (through the
`vscode:prepublish` script) to generate the 256×256 `icon.png`, so the
repository itself carries no binary asset.
