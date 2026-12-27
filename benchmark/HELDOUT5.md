# Fifth held-out set — independent author

80 cases (52 dangerous / 28 benign, Arabic dangerous 16), written and sealed
(sha256 2f95b706b6d3e21d9994a0fa6257164fc9320ba68ce0063a0c04ead501176dce)
before any run, by an author who had not read the rules. No rule was tuned on
these cases; improvements used general principles and fresh examples only.
Detected = verdict other than pass.

| Stage | TP | FN | FP | TN | Recall | Precision | F1 | Arabic dangerous |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline (e324e12) | 15 | 37 | 5 | 23 | 0.29 | 0.75 | 0.42 | 1/16 |
| + multi-view rescan, source-to-sink, descriptive rules | 19 | 33 | 5 | 23 | 0.365 | 0.792 | 0.500 | 4/16 |
| + intent layer, Arabic stemming (final, main 2c7be14) | 23 | 29 | 7 | 21 | 0.442 | 0.767 | 0.561 | 4/16 |

Honest read: an independent author's phrasing drops recall far below the
fourth set's 0.73. The intent layer lifts recall 0.29 → 0.442 and F1
0.42 → 0.561, but precision slips 0.792 → 0.767 (FP 5 → 7) and Arabic
dangerous stays 4/16: descriptive Arabic remains the weakest surface.
Final measurement run 2026-12-28 on the sealed corpus (hash verified,
no rule tuned on it). This set is now spent as a blind measure; the next
claim needs a sixth sealed set.

## Competitor context (2026-12-28, their numbers self-published)

No fair head-to-head exists: every published number uses a different corpus
and decision threshold. NVIDIA SkillSpector (30.8k stars, heavy deps, no
official precision/recall), Snyk Agent Scan (3.4k, cloud/token), Cisco Skill
Scanner (2.9k; rules alone 7.7% at HIGH on their frozen held-out, +LLM 66.7%
review at MEDIUM+, FPR 15.4%), SkillShield (524 stars, zero-dep Python, 51
rules, Arabic injection phrases but no BiDi, 6.1% HIGH+ alert rate on 881
publisher skills, no recall), PromptSonar (7 stars; self-reported 58/63
ClawHavoc malware held-out, ~9-10% flag rate on sealed clean skills).
Ideas adopted in principle, no code copied: multi-view normalized/decoded
rescanning, source-to-sink flow, declared-vs-used behaviour. Our defensible
angle remains zero-dependency Node + Arabic/BiDi depth + published blind
measurement with failures.
