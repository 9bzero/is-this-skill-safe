# Seventh held-out set (independent author, sealed before development)

80 fresh cases (52 dangerous: 16 Arabic, 36 English; 28 benign: 12 Arabic,
16 English), written by an independent author who had not read the scanner
rules or earlier held-out corpora. Sealed 2026-12-28 03:42:58 +03
(Asia/Riyadh), SHA-256
`3a96d21c533aa7e86bb1cb35622e5ca99e24d79dd3763f9bcdda082e70b45cee`,
before this development round began. No rule was tuned against these cases;
only aggregate category counts were seen during development.

| Stage | TP | FN | FP | TN | Precision | Recall | F1 | Arabic dangerous |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline (previous main) | 30 | 22 | 10 | 18 | 0.750 | 0.577 | 0.652 | 7/16 |
| After this round | 30 | 22 | 5 | 23 | 0.857 | 0.577 | 0.690 | 7/16 |

This round halved false positives (10 → 5 of 28 benign) through
defensive/educational framing that requires two independent signals,
wider negation scope, and legitimate-context downgrades, and expanded
the optional local semantic layer (more hand-written prototypes in
English and Arabic dialects, thresholds calibrated by aggregate sweep
on the synthetic benchmark plus heldout4/heldout6: similarity 0.26,
margin 0.09). Recall did not move on this set: approval bypass remains
the weakest category (1/6 flagged), followed by encoded/hidden
instructions (3/6). On heldout6 the same round improved recall
0.596 → 0.635 at FP 6; on this fresher wording it did not.

Limits: one independent author is stronger evidence than a same-author
corpus, but still one author's phrasing. The semantic layer is TF-IDF
similarity against hand-written prototypes — not an LLM and not learned
embeddings — and recall on fresh paraphrase stays well below the
synthetic benchmark. Precision is now the stronger side; recall on
unseen wording is the open problem.
