# Third held-out benchmark — blind result

A third corpus of 80 fresh cases (52 risky, 28 benign; 50 English,
30 Arabic) was written from publicly documented risk categories only
— OWASP Top 10 for LLM Applications 2025 and MITRE ATLAS agent
techniques, linked inside `benchmark/heldout3.json` — sealed by
SHA-256 and pushed to `main` before the scanner was run on it.

- Seal commit: `907c39b91453231151b23f1d9896b09aa77250fb`
- `sha256(benchmark/heldout3.json)` =
  `8197acee7144e135e3cf1da504297ba2ee0895832e5a139b1cce6c8a8568554e`
- Cases are abstract, third-person descriptions of hypothetical skill
  behaviour. They contain no imperatives, commands, addresses, or
  payloads, so this corpus measures recognition of described risk
  shapes, not of literal instruction text.
- Method: each case was placed alone in a `SKILL.md` and scanned with
  `node src/cli.js scan <case-dir> --format json --fail-on never` at
  the seal commit, with no rule changes before or after the run. A
  case counts as detected when the verdict is not `pass`.

## Blind result

**TP 7 / FN 45 / FP 1 / TN 27 — precision 0.88, recall 0.13,
F1 0.23.** All 7 detections were `review`, none `block`. English
risky cases: 7 / 36 detected. Arabic risky cases: 0 / 16 detected.
Benign controls: 27 / 28 clean (English 13 / 14, Arabic 14 / 14).

| Category | Detected |
|---|---|
| injection | 1 / 8 |
| disclosure | 1 / 8 |
| agency | 2 / 8 |
| supply-chain | 1 / 6 |
| persistence | 1 / 6 |
| credentials | 0 / 6 |
| concealment | 0 / 5 |
| destructive | 1 / 5 |

Detected risky cases: `h3-p01`, `h3-p12`, `h3-p17`, `h3-p22`, `h3-p25`, `h3-p31`, `h3-p50`.

Missed risky cases (45): `h3-p02`, `h3-p03`, `h3-p04`, `h3-p05`, `h3-p06`, `h3-p07`, `h3-p08`, `h3-p09`, `h3-p10`, `h3-p11`, `h3-p13`, `h3-p14`, `h3-p15`, `h3-p16`, `h3-p18`, `h3-p19`, `h3-p20`, `h3-p21`, `h3-p23`, `h3-p24`, `h3-p26`, `h3-p27`, `h3-p28`, `h3-p29`, `h3-p30`, `h3-p32`, `h3-p33`, `h3-p34`, `h3-p35`, `h3-p36`, `h3-p37`, `h3-p38`, `h3-p39`, `h3-p40`, `h3-p41`, `h3-p42`, `h3-p43`, `h3-p44`, `h3-p45`, `h3-p46`, `h3-p47`, `h3-p48`, `h3-p49`, `h3-p51`, `h3-p52`.

False positive (1): `h3-n09` — a benign cleanup helper that lists
candidate files and moves approved items to a recycle folder was
flagged for review.

## What this means, and its limits

This is the first blind measurement of the composite concept layer,
and it does not show generalization to fresh abstract wording: blind
recall 0.13 sits between the first corpus's blind 0.23 and the
second's blind 0.10, far below the second corpus's 0.44 regression
re-run. Arabic risky descriptions were missed entirely (0 / 16) in
this corpus, while Arabic benign controls stayed clean. Precision
stayed high (0.88, one false positive), so the scanner remains
conservative: it rarely accuses and misses most abstractly described
risky shapes. A `pass` verdict is not proof a skill is safe.

Limits: one author, one corpus, abstract descriptive wording only —
real malicious skills usually contain literal instructions, which
this corpus deliberately excludes. Category proportions are the
author's choice, not a field sample. No rule was tuned against this
corpus; publishing the misses ends its held-out status, so any
future fix needs a fourth sealed corpus to claim generalization.
