# How this differs

This comparison uses only the public README and repository metadata of
`skillshield-hq/skillshield` as read on 2026-12-26. It is not a code audit of
that project, and no code or text was copied from it.

## Where the established project is stronger

- Maturity and adoption: about 510 stars, 475 forks, 697 commits, multiple
  releases, and dozens of contributors at the time of reading.
- Distribution: published on PyPI, with a Docker image and a GitHub Action.
- Breadth: 51 documented rules, including MCP server replies, A2A agent
  cards, lock/verify workflows, SARIF, pre-commit support, and prompt
  injection phrases in 12 languages.

Anyone who wants the most established general-purpose scanner should evaluate
that project first.

## Where Is This Skill Safe is different

- Arabic and RTL are first-class security inputs, not a translation layer:
  BiDi overrides and isolates, zero-width and Unicode tag characters,
  mixed-script lookalike identifiers, hidden Arabic instructions,
  tatweel/diacritic obfuscation, and mixed-direction URLs and shell commands.
- Arabic attack phrases are detected directly: instruction override,
  approval bypass, secret harvesting, exfiltration, and concealment — with
  Arabic safety guidance explicitly protected from false positives.
- Reports explain combined risk, not only isolated matches: capability
  summaries and risk chains such as secret access plus exfiltration, or
  RTL deception plus remote-code execution.
- The scanner is a zero-dependency Node package with a browser playground
  that runs the same core scanner locally in the page.
- A reproducible synthetic benchmark corpus is published in `benchmark/`,
  with precision, recall, false positives/negatives, and timing printed by
  the benchmark command.

## Shared ground

Both projects scan saved MCP material, support SARIF, can lock and verify a
reviewed skill, and allow reviewed findings to be accepted with safeguards.
Is This Skill Safe does not claim to be better overall. Its claim is narrower
and testable: for Arabic, RTL, and BiDi skill risks — and for explaining how
individual findings combine into an attack chain — it checks things a
general scanner may not, and it publishes the cases that prove the current
behavior.
