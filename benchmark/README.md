# Benchmark

This is a small, synthetic, reproducible corpus for regression evidence — not
a claim about every agent skill in the wild.

## Corpus

240 labeled cases: 20 curated file cases in `cases.json` plus 220 generated variants (see below). Curated cases:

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
| Cases | 240 |
| True positives | 133 |
| True negatives | 107 |
| False positives | 0 |
| False negatives | 0 |
| Precision | 1.00 |
| Recall | 1.00 |
| F1 | 1.00 |

Timing varies by machine; the benchmark command reports it on every run
instead of baking a universal speed claim into this file.

## Limits

The corpus is intentionally published and therefore easy to overfit. Treat it
as a regression gate and a transparency artifact. A stronger future benchmark
needs held-out, independently collected skills with labels reviewed by people
who did not write the rules.


The corpus now contains 240 labeled cases: 20 curated file cases plus 220 generated safe/malicious variants across English, Arabic, multilingual injection, and common attack patterns. Generated variants measure rule coverage and regression behavior; they are not a substitute for an independently collected real-world corpus.

## Chart data

`chart-data.json` holds the confusion matrix and metrics in a flat shape for
plotting. Regenerate the numbers with `node src/cli.js benchmark`; timing is
machine-dependent and intentionally excluded from the chart data.

```mermaid
xychart-beta
  title "Benchmark confusion matrix (240 cases)"
  x-axis ["True positives", "True negatives", "False positives", "False negatives"]
  y-axis "Cases" 0 --> 140
  bar [133, 107, 0, 0]
```
