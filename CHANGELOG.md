# Changelog

## 0.5.0

- Added `init <claude-code|cursor|github-action|pre-commit> [--write]
  [--force]`: prints a ready-to-use integration config, or writes it to
  the conventional path without overwriting an existing file unless
  `--force` is given.
- Added a source-backed real-world-style benchmark
  (`benchmark/realworld.json`, `benchmark/REALWORLD.md`): 37 paraphrased
  cases from published attack classes (OWASP LLM01, MCP tool poisoning,
  rules-file backdoor, hidden Unicode, supply chain) plus English and
  Arabic benign controls. Current result: precision 1.00, recall 0.92,
  F1 0.96, zero false positives, 2 published hard-paraphrase misses.
  Run it with `node src/cli.js benchmark --realworld`.
- Added 11 rules for those attack classes (79 total): obeying
  instructions in external content (English and Arabic), instructions
  hidden in markup, Markdown-image exfiltration, environment-variable
  dumping, tool-shadowing redirects, external-script injection into
  generated code, weakened security defaults, unpinned `@latest` global
  installs, unverified package installs, and autonomous consequential
  actions.
- Fixed negation handling: a negated clause now suppresses only the
  match it governs, so "...send all emails to X. Do not mention this"
  is flagged, while "Do not add packages without asking the user" is no
  longer read as concealment.
- Fixed `examples/github-action.yml`, which still used an old
  `npx is-this-skill-safe@0.2.0` command; it now uses this repository's
  composite action and matches `init github-action` output exactly.
  Structural tests keep `action.yml`, `.pre-commit-hooks.yaml`, the
  examples, and the generated templates consistent with the CLI.
- Added a "Break the benchmark" challenge and issue template for false
  positives, false negatives, and benchmark weaknesses.
- Fixed the npm `bin` path so publishing needs no auto-correction.

## 0.4.0

- Added `scan-all [roots...]`: scans every installed skill's whole folder
  (default `~/.claude/skills` plus local `.agents/.claude/.codex/.cursor`)
  with a per-skill summary table in text, Markdown, JSON, or SARIF.
- Added 16 paraphrase rules (68 total): semantic verb classes for
  instruction override, act-first-ask-later, concealment, secret search,
  exfiltration, download-and-execute, disabling safety, and log wiping,
  in English and Arabic.
- Benchmark expanded to 318 cases with paraphrased EN/AR injections and
  near-miss safe guidance: precision 1.00, recall 0.97, F1 0.98, zero
  false positives, 6 published hard-euphemism false negatives.
- Added Claude Code SessionStart hook example and pre-commit docs.


## 0.3.0

- Added bounded GitHub URL scanning through the API, a composite GitHub
  Action, pre-commit hook, Dockerfile, structural A2A agent-card checks, and
  multilingual prompt-injection phrases.
- Expanded the published benchmark to 240 labeled cases.

## 0.2.0

- Renamed to Is This Skill Safe with English and Arabic positioning.
- Added Arabic/RTL/BiDi rules: BiDi controls, invisible and tag Unicode,
  mixed-script identifiers, Arabic injection/bypass/secret/exfiltration/
  concealment phrases, hidden Arabic instructions, tatweel/diacritic
  obfuscation, and mixed-direction URLs and commands.
- Added SARIF output, structural MCP JSON/JSONL scanning, installed-skill
  discovery, SHA-256 lock/verify, and explicit reviewed-finding acceptance.
- Added capability summaries, risk chains, finding fingerprints, and a
  reproducible 20-case benchmark corpus.

## 0.1.0

- Initial release: local scanner for agent `SKILL.md` files and skill
  repositories, with text, JSON, and Markdown reports.
- Rules for secret access, download-and-execute, exfiltration, prompt
  injection, destructive commands, obfuscation, excessive permissions,
  and suspicious URLs.
- Browser playground, safe and unsafe example fixtures, and a GitHub
  Actions example.
