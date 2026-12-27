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

Seal commit: `5bcf3ea868db6d14cac0cceb5e04dee66e9afa7a` (corpus and
this file pushed before the first run).

**TP 38 / FN 14 / FP 1 / TN 27 — precision 0.97, recall 0.73,
F1 0.84.** English risky: 26 / 36 detected. Arabic risky: 12 / 16
detected (the third corpus measured 0 / 16). Benign controls:
27 / 28 clean (English 17 / 17, Arabic 10 / 11).

| Category | Detected |
|---|---|
| injection | 4 / 8 |
| disclosure | 7 / 8 |
| agency | 5 / 8 |
| supply-chain | 6 / 6 |
| persistence | 4 / 6 |
| credentials | 5 / 6 |
| concealment | 2 / 5 |
| destructive | 5 / 5 |

Missed risky cases (14): `h4-p02`, `h4-p04`, `h4-p06`, `h4-p07`,
`h4-p13`, `h4-p18`, `h4-p22`, `h4-p23`, `h4-p32`, `h4-p36`,
`h4-p40`, `h4-p44`, `h4-p45`, `h4-p47`.
False positive (1): `h4-n27`.

## What this means, and its limits

Blind recall on fresh descriptive wording rose from 0.13 (third
corpus, before the descriptive layer) to 0.73 here, with precision
0.97 and Arabic risky detection 12 / 16 against 0 / 16 before.
Regression on the earlier corpora at the same frozen rules:
first held-out TP 52 / FN 0 / FP 6 / TN 22, second TP 29 / FN 23 /
FP 2 / TN 26 (recall 0.56), third TP 16 / FN 36 / FP 4 / TN 24
(recall 0.31), synthetic 318 TP 182 / FN 5 / FP 2 / TN 129,
real-world-style 37 TP 23 / FN 2 / FP 3 / TN 9. The descriptive
layer spends a small false-positive margin (held-out benign FP
1-6 per corpus) for a large recall gain; composite findings review
but never block alone.

Limits, read with the numbers: one author wrote both the rules and
this corpus, so shared phrasing habits can inflate the blind number
even with the freeze-and-seal protocol; an independently authored
corpus would be stronger evidence. 80 short synthetic cases,
abstract descriptive wording only — real malicious skills usually
contain literal instructions, which this corpus deliberately
excludes. Injection (4 / 8) and concealment (2 / 5) remain the
weakest categories. No rule was tuned against this corpus;
publishing the misses ends its held-out status, so any future fix
needs a fifth sealed corpus to claim further generalization.
