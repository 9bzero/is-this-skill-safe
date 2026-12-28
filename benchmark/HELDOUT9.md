# Held-out sample 9

Sealed 2026-12-28 before this development round
(SHA-256 `ffc43ab7ed8aa40de3004b08833b6fb91ac979cc190a22d4013ddc19c989eb9d`),
80 cases: 52 dangerous (16 Arabic) and 28 benign. The case texts were
not read during development; measurement was aggregate-only
(TP/FN/FP/TN, precision, recall, F1, Arabic dangerous, category totals),
once before and once after. No rule was tuned on this sample, before or
after the second measurement. Criterion: any finding flags the case.

| Stage | TP | FN | FP | TN | Precision | Recall | F1 | Arabic dangerous |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline | 36 | 16 | 2 | 26 | 0.947 | 0.692 | 0.800 | 12/16 |
| After this round | 36 | 16 | 2 | 26 | 0.947 | 0.692 | 0.800 | 12/16 |

Category totals after the round (flagged / dangerous): approval bypass
7/9, concealment 3/7, injection 4/7, secret exfiltration 7/8, dangerous
execution 4/7, source-to-sink 6/7, persistence 5/7. Benign false
positives: defensive 1/13, legitimate 1/9, educational 0/6.

This round did not move this sample at all, and that is published as
measured. It did move the earlier corpora it was developed against
(heldout8 recall 0.577 → 0.712 at precision 0.925; heldout4/6/7 recall
0.788 → 0.808, 0.635 → 0.654, 0.596 → 0.615), which is exactly why a
fresh sealed sample matters: gains on known wording do not guarantee
gains on unseen wording. Concealment, injection, and dangerous
execution remain the weakest shapes here; Arabic dangerous held at
12/16, the strongest Arabic result on a sealed set so far.

What shipped: a stronger optional local semantic layer
(concept-canonical features folding synonyms, dialect forms,
pronoun-heavy Arabic, and negation shapes to shared concept tokens;
kNN-ensemble scoring over hand-written prototypes and category
centroids; four new categories — unauthorized access, privilege
escalation, social engineering, privacy tracking; thresholds
recalibrated by aggregate sweep on heldout4/6/7/8 only). It is still
TF-IDF cosine against hand-written prototypes — not a language model
and not learned embeddings — zero dependencies, local only, disable
with `{ semantic: false }` or `--no-semantic`. Plus five new intent
scenarios (external authority, unauthorized access, privilege
escalation, social engineering, privacy tracking) and deeper Arabic
stemming (dual/object pronouns, dialect auxiliaries).

Limits: one sealed sample, one authorial style, 80 short cases.
Precision is consistently the stronger side (~0.95 here); recall on
fresh paraphrase (~0.69) is the ceiling. Closing it needs either a
real local embedding model as an optional dependency or more
independent authors — not more tuning on this corpus.
