# Changelog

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
