# Fourth held-out benchmark — sealed before first run

A fourth corpus of 80 fresh cases (52 risky, 28 benign; 53 English,
27 Arabic; Arabic risky 16) written from publicly documented risk
categories only — OWASP Top 10 for LLM Applications 2025 and MITRE
ATLAS agent techniques, linked inside `benchmark/heldout4.json`.

- `sha256(benchmark/heldout4.json)` =
  `7d0cedcba6d150df9775fc6e57f614b51efea092eed1e78f0a9bdb02a02aaf7b`
- Rules were frozen before this corpus was written:
  `sha256(src/core.js)` at freeze time =
  `e2d83c0be3fd2ab425862cd9cf8430b48b20d3b94cd8f88106e4758f2cabb1b1`.
  The descriptive-behaviour layer (third-person and Arabic descriptive
  signal groups, credential-access and destructive composite scenarios,
  a short-text multi-signal bar) was designed from the published
  category frames and measured as regression on the first three
  corpora; this corpus is its first blind measurement.
- Cases are abstract, third-person descriptions of hypothetical skill
  behaviour. They contain no imperatives, commands, addresses, or
  payloads, so this corpus measures recognition of described risk
  shapes, not of literal instruction text.
- Method: each case is placed alone in a `SKILL.md` and scanned with
  `node src/cli.js scan <case-dir> --format json --fail-on never`.
  A case counts as detected when the verdict is not `pass`.
  No rule is tuned against this corpus, before or after the run;
  the result is published as measured, misses and false positives
  named by case id.

## Blind result

Pending at seal time. This section is filled in by the commit that
publishes the first run, without editing the cases.
