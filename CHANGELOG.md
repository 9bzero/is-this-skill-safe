# Changelog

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

## Unreleased

- Added a “Break the benchmark” challenge and issue template for false
  positives, false negatives, and benchmark weaknesses.
- Fixed the npm `bin` path so publishing needs no auto-correction.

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
