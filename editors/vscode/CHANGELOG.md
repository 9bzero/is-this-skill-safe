# Changelog

## 0.1.0 — unreleased

First prepared release. Not published to the VS Code Marketplace yet;
the `publisher` field is still the placeholder `s`.

- Scan the current file or every skill/instruction file in the workspace
  (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`) and show findings
  as diagnostics.
- Scan on save, configurable with `isThisSkillSafe.scanOnSave`.
- Runs the `is-this-skill-safe` CLI locally, either through `npx` or a
  local checkout set with `isThisSkillSafe.cliPath`.
- Disabled in untrusted and virtual workspaces.
