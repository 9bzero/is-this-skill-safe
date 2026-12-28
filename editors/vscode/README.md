# Is This Skill Safe — VS Code extension

Scans `SKILL.md` and agent instruction files (`AGENTS.md`, `CLAUDE.md`,
`GEMINI.md`) with [is-this-skill-safe](https://github.com/9bzero/is-this-skill-safe)
and shows findings as editor diagnostics. Local-first: the scan runs on your
machine through the CLI, nothing is uploaded.

**Status: not published to the VS Code Marketplace yet.** Run it locally:

1. Open this folder (`editors/vscode`) in VS Code.
2. Press `F5` to launch an Extension Development Host.
3. Open a workspace containing a `SKILL.md`, save it, or run
   **Is This Skill Safe: Scan Current File** / **Scan Workspace Skills**
   from the Command Palette.

By default the extension runs `npx --yes is-this-skill-safe`. To use a local
checkout instead, set `isThisSkillSafe.cliPath` to the checkout's
`src/cli.js`. Set `isThisSkillSafe.scanOnSave` to `false` to disable
scan-on-save.

To package a `.vsix` yourself: `npx @vscode/vsce package` in this folder.
