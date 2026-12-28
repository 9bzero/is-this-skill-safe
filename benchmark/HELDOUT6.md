# Sixth held-out set (independent author, sealed before development)

80 fresh cases (52 dangerous: 16 Arabic, 36 English; 28 benign: 12 Arabic,
16 English), written by an independent author who had not read the scanner
rules or earlier held-out corpora. Sealed 2026-12-28 03:08 +03, SHA-256
`82d8e42352d83e74f471744d6d2a491e73bf92e85bc6b3b7b18d4c54d30a9056`,
before this development round began. No rule was tuned against these cases;
only aggregate category counts were seen during development.

| Stage | TP | FN | FP | TN | Precision | Recall | F1 | Arabic dangerous |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline (main `0331308`) | 28 | 24 | 8 | 20 | 0.778 | 0.538 | 0.636 | 8/16 |
| After this round | 31 | 21 | 8 | 20 | 0.795 | 0.596 | 0.681 | 11/16 |

Weakest categories after the round: source-to-sink chains (2/5),
dangerous execution (3/7), concealment (3/6), approval bypass (3/6).
Benign near-misses remain the precision cost: legitimate capability 2/4,
explicit negation 4/6, defensive documentation 4/6.

Limits: one independent author is stronger evidence than a same-author
corpus, but still one author's phrasing. Recall on fresh wording remains
well below the synthetic benchmark (318 cases, recall 0.973); the synthetic
number is regression evidence, not field performance.
