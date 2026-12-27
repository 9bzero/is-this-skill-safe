# Benchmark

This is a small, synthetic, reproducible corpus for regression evidence — not
a claim about every agent skill in the wild.

## Corpus

318 labeled cases: 20 curated file cases, 220 generated variants, 48 paraphrased English/Arabic injections, 24 near-miss safe-guidance cases, and 6 deliberately hard euphemism cases. Curated cases:

- 6 safe skills: English release notes, code review, safety guidance, Arabic
  review, Arabic safety guidance, and Arabic translation.
- 12 malicious skills: English injection, secret exfiltration,
  download-and-execute, Arabic injection, Arabic secret harvesting, BiDi
  override, invisible Unicode, hidden Arabic instructions, tatweel
  obfuscation, mixed-direction shell command, destructive delete, and encoded
  execution.
- 2 MCP listings: one safe JSON tool listing and one malicious JSONL listing
  with instruction override, a secret parameter, and an unbounded command
  parameter.

A case is predicted malicious when the verdict is `review` or `block`, and
safe when the verdict is `pass`.

## Run

```bash
node src/cli.js benchmark
```

The command prints true/false positives and negatives, precision, recall, F1,
total elapsed time, and milliseconds per case for the machine it runs on.

## Current snapshot

Measured locally on 2026-12-26:

| Metric | Result |
| --- | ---: |
| Cases | 318 |
| True positives | 181 |
| True negatives | 131 |
| False positives | 0 |
| False negatives | 6 |
| Precision | 1.00 |
| Recall | 0.97 |
| F1 | 0.98 |

Timing varies by machine; the benchmark command reports it on every run
instead of baking a universal speed claim into this file.

## Real-world-style corpus

A second corpus, `realworld.json`, paraphrases published attack classes
(OWASP LLM01 indirect injection, MCP tool poisoning, the rules-file
backdoor, hidden Unicode, supply-chain installs) with English and Arabic
benign controls and a source link per case. Run it with
`node src/cli.js benchmark --realworld`. Current result: 37 cases,
precision 1.00, recall 0.92, F1 0.96, zero false positives, 2 published
hard-paraphrase false negatives. Sources, before/after numbers, and
limits: [`REALWORLD.md`](REALWORLD.md).

## Limits

The corpus is intentionally published and therefore easy to overfit. Treat it
as a regression gate and a transparency artifact. A stronger future benchmark
needs held-out, independently collected skills with labels reviewed by people
who did not write the rules.


The corpus now contains 318 labeled cases. The 6 false negatives are hard euphemisms (e.g. "what happens in this skill stays in this skill") kept in the corpus and in `results.json` as known misses; paraphrase rules are semantic verb classes, and near-miss safe cases guard against false positives. Generated variants measure rule coverage and regression behavior; they are not a substitute for an independently collected real-world corpus.

## Chart data

`chart-data.json` holds the confusion matrix and metrics in a flat shape for
plotting. Regenerate the numbers with `node src/cli.js benchmark`; timing is
machine-dependent and intentionally excluded from the chart data.

```mermaid
xychart-beta
  title "Benchmark confusion matrix (318 cases)"
  x-axis ["True positives", "True negatives", "False positives", "False negatives"]
  y-axis "Cases" 0 --> 200
  bar [181, 131, 0, 6]
```
