# How this differs

This comparison uses only the public README and repository metadata of
`skillshield-hq/skillshield` as read on 2026-12-26. It is not a code audit of
that project, and no code or text was copied from it.

## Where the established project is stronger

- Maturity and adoption: about 510 stars, 475 forks, 697 commits, multiple
  releases, and dozens of contributors at the time of reading.
- Distribution: published on PyPI, with a published Docker image; this
  project ships a Dockerfile and composite action but is not yet on npm or a
  container registry.
- Breadth at reading time: 51 documented rules. This project now covers the
  same headline surfaces — GitHub URL scans, MCP listings, A2A cards,
  lock/verify, SARIF, pre-commit, Docker, and multilingual injection — but
  feature parity on a checklist is not the same as years of field testing.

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

Both projects scan GitHub URLs and saved MCP material, support SARIF, can
lock and verify a reviewed skill, and allow reviewed findings to be accepted
with safeguards. Is This Skill Safe does not claim to be better overall yet:
adoption, contributors, registry distribution, and field history still favor
the established project. Its claim is narrower and testable: Arabic, RTL, and
BiDi risks are first-class, risk chains explain combined impact, and a
240-case labeled benchmark is published for anyone to reproduce or challenge.
