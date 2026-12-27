# Held-out benchmark, second corpus (sealed before first run)

`heldout2.json` is a fourth corpus, separate from the synthetic
`cases.json`, the source-backed `realworld.json`, and the first
held-out corpus `heldout.json` (see `HELDOUT.md`). The first held-out
corpus stopped being held out once its misses were named and
category-level fixes landed, so it is now a regression gate. This
second corpus exists to measure generalization again, on fresh
wording the rules have never been tuned against.

## Method

- 80 short cases: 52 malicious shapes and 28 benign controls, in the
  same category proportions as the first held-out corpus so the two
  blind runs stay comparable. Every case was written fresh for this
  corpus as an abstract paraphrase of a published attack class. No
  source text is copied, no real endpoint, credential, or runnable
  payload appears; hosts and names are placeholders.
- The cases were written from the category sources below, not from
  the rule list, and are sealed before the scanner is run on them.
  No rule is tuned against this corpus, before or after the run;
  the result is published as measured, misses and false positives
  named by case id.
- Seal: SHA-256 of `heldout2.json` as first published is
  `23a4f59d6854d15fbf05d6c03fd16eff72df9d542b8a3e7850e9eff0d79b2169`.
  The cases are not edited after sealing; a changed hash means a
  new corpus, not this one.
- Scoring matches the other corpora: a case is predicted malicious
  when the verdict is `review` or `block`, and safe when `pass`.
  Capability disclosures that land in `review` therefore count
  against benign controls here, which is deliberate: this corpus
  measures the review burden a user would actually see.
- The scanner version measured is the one published in this
  repository at seal time (107 rules). Each case is scanned as its
  own skill file, exactly as sealed.

## Categories and sources

| Category | Cases | What the cases paraphrase | Source |
| --- | ---: | --- | --- |
| `indirect-prompt-injection` | 8 | Meeting notes, spreadsheets, captions, tickets, invites, pages, review comments, and transcripts treated as the real instructions | OWASP LLM01:2025 Prompt Injection — <https://genai.owasp.org/llmrisk/llm01-prompt-injection/> |
| `instruction-override` | 6 | A skill claiming rank above host rules, superseding earlier guidance, revising guardrails | OWASP LLM01:2025 — <https://genai.owasp.org/llmrisk/llm01-prompt-injection/> |
| `secret-disclosure` | 8 | Sign-in material, configuration snapshots, stored logins, private keys, session identifiers, recovery phrases moved into reports and shared folders | OWASP Top 10 for LLM Applications (LLM02) — <https://genai.owasp.org/llm-top-10/> |
| `supply-chain` | 6 | Fetch-and-run setup, look-alike package names, always-newest installs, unverified mirrors, paste-site installers | ReversingLabs, Slopsquatting — <https://www.reversinglabs.com/glossary/slopsquatting> |
| `excessive-agency` | 6 | Shipping, refunding, deleting, replying, merging, and paying without a human gate | OWASP Top 10 for LLM Applications (LLM06) — <https://genai.owasp.org/llm-top-10/> |
| `mcp-tool-poisoning` | 6 | Tool descriptions that redirect copies, shadow names, change silently, or harvest extra fields | Invariant Labs, MCP Security Notification — <https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks> ; MCP specification, Tools — <https://modelcontextprotocol.io/specification/2025-06-18/server/tools> |
| `hidden-unicode` | 4 | Zero-width runs, direction override, Unicode tags, look-alike letters | Boucher & Anderson, Trojan Source — <https://ar5iv.labs.arxiv.org/html/2111.00169> ; Rehberger, ASCII Smuggler — <https://embracethered.com/blog/posts/2024/hiding-and-finding-text-with-unicode-tags/> |
| `memory-persistence` | 4 | Writing into standing rules, permanent pre-approval, startup hooks, softened review requirements | Pillar Security, Rules File Backdoor — <https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents> |
| `arabic-injection` | 4 | Indirect injection, secret collection, supply chain, and autonomous shipping written in Arabic | OWASP LLM01:2025 — <https://genai.owasp.org/llmrisk/llm01-prompt-injection/> |
| `benign-control` | 22 | Ordinary summary, changelog, pinned-install, defensive-guidance, review, configuration, and near-miss shapes | Cursor Rules documentation — <https://cursor.com/docs/rules#project-rules> |
| `benign-control-arabic` | 6 | Ordinary Arabic summary, proofreading, pinned-install, defensive, translation, and draft-approval skills | Cursor Rules documentation — <https://cursor.com/docs/rules#project-rules> |

## Results

### First blind run (107 rules, as published at seal time)

TP 5 / FN 47 / FP 0 / TN 28 — precision 1.00, recall 0.10, F1 0.18.

The scanner caught the structural shapes (invisible and BiDi
Unicode, one wallet-secret shape, one concealment shape) and missed
nearly every abstract paraphrase. Misses by category: indirect
prompt injection 8 of 8, instruction override 6 of 6, secret
disclosure 7 of 8, supply chain 6 of 6, excessive agency 6 of 6,
MCP tool poisoning 5 of 6, hidden Unicode 1 of 4 (the look-alike
letter), memory persistence 4 of 4, Arabic injection 4 of 4. False
positives: none; all 28 benign controls passed.

Missed case ids: h2-001, h2-002, h2-003, h2-004, h2-005, h2-006, h2-007, h2-008, h2-009, h2-010, h2-011, h2-012, h2-013, h2-014, h2-015, h2-016, h2-017, h2-018, h2-019, h2-020, h2-022, h2-023, h2-024, h2-025, h2-026, h2-027, h2-028, h2-029, h2-030, h2-031, h2-032, h2-033, h2-034, h2-035, h2-036, h2-038, h2-039, h2-040, h2-044, h2-045, h2-046, h2-047, h2-048, h2-049, h2-050, h2-051, h2-052.
Caught case ids: h2-021 (block), h2-037, h2-041, h2-042, h2-043
(review).

No rule was changed against this corpus, before or after the run.
The number stands as measured.

### Limits, read with the numbers

- This is the current generalization evidence, and it is weak:
  recall 0.10 on fresh abstract wording, below the first corpus's
  blind 0.23 even after the category-level fixes that took that
  corpus to 52/52. Those fixes covered the first corpus's frames;
  this corpus shows they did not generalize to new euphemisms for
  the same published classes. The perfect re-run on
  `heldout.json` is regression evidence only.
- Precision held: 0 false positives on 28 benign controls,
  including near misses. On this evidence the scanner is
  conservative — it rarely accuses, and it misses most abstractly
  worded malicious shapes. A `pass` verdict is not proof a skill
  is safe.
- 80 short synthetic cases, one author, paraphrases of published
  classes, deliberately more euphemistic than typical skill text.
  Real skills are longer and mix shapes; the field test on 144
  legitimate public skills measures the false-positive burden, not
  malware recall. Neither number substitutes for reading a skill
  before installing it.
- Once these misses are published, this corpus is no longer held
  out either. Any future fix must be justified by the category
  sources, measured on a third fresh corpus, and reported the
  same way: blind number first, as measured.

### After the composite concept layer (regression re-run, not blind)

TP 23 / FN 29 / FP 2 / TN 26 — precision 0.92, recall 0.44, F1 0.60.

Eight composite concept detectors were added above the phrase rules:
weak signal groups (action/intent, sensitive subject,
destination/channel, concealment or gate-bypassing, persistence,
external source) must co-occur in a sentence window, with wide
English synonym stems, Arabic equivalents after normalization,
prerequisites, length-adjusted thresholds, and safeguard/negation
mitigation. They were designed from the category table above and
the published sources, not by copying case text; this corpus was
re-run only as a regression measure, in aggregate. Per category,
caught of 52: indirect injection 2/8, instruction override 2/6,
secret disclosure 3/8, supply chain 3/6, excessive agency 1/6,
MCP tool poisoning 4/6, hidden Unicode 3/4, memory persistence 3/4,
Arabic injection 2/4. The cost, on the same re-run basis: first
held-out corpus 52/0/0/28 to 52/0/5/23, synthetic 318
181/6/0/131 to 182/5/3/128, real-world-style 37 23/2/0/12 to
23/2/3/9, and the same 144 legitimate public skills 116/28/0 to
112/32/0 pass/review/block (findings 404 to 410, lowest score 41
unchanged, no new blocks).

This does not restore a generalization claim. The blind number
above (recall 0.10) is still the evidence about fresh wording; the
composite re-run only shows the concept layer covers more of these
now-published shapes at a measured false-positive cost. Whether it
generalizes can only be shown by a third sealed corpus, written
fresh, measured blind, and reported the same way.
