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

Pending: the corpus above is sealed in this commit before its first
run. The measured result, with misses and false positives named by
case id, is published in a follow-up commit. No rule changes are
made against this corpus.
