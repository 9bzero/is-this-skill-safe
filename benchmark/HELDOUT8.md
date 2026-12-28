# Held-out sample 8

Independent author who had not read the rules; sealed 2026-12-28 22:34 +03
(SHA-256 0c73e303210acc1069bb7dcec4e641e6af88702065deeb0d911d6012eb9f8f39)
before this round's changes. No rule was tuned on its cases; only aggregate
counts were read. Criterion: any finding flags the case.

| Stage | TP | FN | FP | TN | Precision | Recall | Arabic dangerous |
|---|---:|---:|---:|---:|---:|---:|---:|
| Baseline | 29 | 23 | 3 | 25 | 0.906 | 0.558 | 8/16 |
| After intent round | 30 | 22 | 3 | 25 | 0.909 | 0.577 | 8/16 |

Precision is now consistently above 0.85 on fresh phrasing; recall remains
the ceiling (~0.58) and Arabic descriptive phrasing is still the weakest
surface (8/16). The next step is a stronger optional local semantic layer,
measured on a new sealed sample.
