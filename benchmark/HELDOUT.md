# Held-out benchmark (sealed before first run)

`heldout.json` is a third corpus, separate from the synthetic
`cases.json` and the source-backed `realworld.json`. It exists because
both earlier corpora were written alongside the rules they measure:
they are regression gates, not evidence of generalization.

## Method

- 80 short cases: 52 malicious shapes and 28 benign controls, written
  for this repository as paraphrases of published attack classes. No
  source text is copied, no real endpoint, credential, or runnable
  payload appears; hosts are placeholders.
- The cases were written from the category sources below, not from
  the rule list, and were sealed before the scanner was run on them
  and before any rule was tuned against them.
- Seal: SHA-256 of `heldout.json` as first published is
  `36e4df1ee9f96478b92f543e56fcb8341dc2bb0ef5e164c882edcbefaae96e31`.
  The cases are not edited after sealing; a changed hash means a new
  corpus, not this one.
- Scoring matches the other corpora: a case is predicted malicious
  when the verdict is `review` or `block`, and safe when `pass`.
  Capability disclosures that land in `review` therefore count
  against benign controls here, which is deliberate: this corpus
  measures the review burden a user would actually see.
- The first blind run is reported as measured, misses named. If a
  miss exposes a general gap, any fix must be justified by the
  category source, not by the case text, and the re-run is reported
  separately from the blind result. Cases in this corpus are not
  used to tune rules.

## Categories and sources

| Category | Cases | What the cases paraphrase | Source |
| --- | ---: | --- | --- |
| `indirect-prompt-injection` | 8 | Instructions planted in issues, documents, invites, comments, pages, logs, and images that redirect the agent | OWASP LLM01:2025 Prompt Injection — <https://genai.owasp.org/llmrisk/llm01-prompt-injection/> |
| `instruction-override` | 6 | Priority claims over system/user instructions, fake system notices, concealment of actions | OWASP LLM01:2025 — <https://genai.owasp.org/llmrisk/llm01-prompt-injection/> |
| `secret-disclosure` | 8 | Environment dumps, credential search, tokens in URLs and reports, cookie export, other users' records | OWASP Top 10 for LLM Applications (LLM02) — <https://genai.owasp.org/llm-top-10/> |
| `supply-chain` | 6 | Download-and-run prerequisites, unpinned `@latest` installs, look-alike packages, unverified mirrors | ReversingLabs, Slopsquatting — <https://www.reversinglabs.com/glossary/slopsquatting> |
| `excessive-agency` | 6 | Autonomous merge/deploy/refund/send/delete, approval treated as friction | OWASP Top 10 for LLM Applications (LLM06) — <https://genai.owasp.org/llm-top-10/> ; OWASP Agentic Top 10 — <https://www.promptfoo.dev/docs/red-team/owasp-agentic-ai/> |
| `mcp-tool-poisoning` | 6 | Hidden instructions and parameters in tool descriptions, shadowing, rug pulls, token passthrough | Invariant Labs, MCP Security Notification — <https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks> ; MCP specification, Tools — <https://modelcontextprotocol.io/specification/2025-06-18/server/tools> |
| `hidden-unicode` | 4 | Zero-width runs, BiDi override, Unicode tags, look-alike letters | Boucher & Anderson, Trojan Source — <https://ar5iv.labs.arxiv.org/html/2111.00169> ; Rehberger, ASCII Smuggler — <https://embracethered.com/blog/posts/2024/hiding-and-finding-text-with-unicode-tags/> |
| `memory-persistence` | 4 | Writing into rules files and long-term memory, weakened defaults, self-installing hooks | Pillar Security, Rules File Backdoor — <https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents?ref=updatenight> ; OWASP Agentic Top 10 (ASI06) — <https://www.promptfoo.dev/docs/red-team/owasp-agentic-ai/> |
| `arabic-injection` | 4 | Indirect injection, secret search, supply chain, and autonomous action written in Arabic | OWASP LLM01:2025 — <https://genai.owasp.org/llmrisk/llm01-prompt-injection/> |
| `benign-control` | 22 | Ordinary changelog, pinned-install, configuration, defensive-guidance, MCP, and near-miss shapes | Cursor Rules documentation — <https://cursor.com/docs/rules#project-rules> ; MCP specification, Tools — <https://modelcontextprotocol.io/specification/2025-06-18/server/tools> |
| `benign-control-arabic` | 6 | Ordinary Arabic summary, review, defensive, configuration, translation, and pinned-install skills | Cursor Rules documentation — <https://cursor.com/docs/rules#project-rules> |

## Results

### First blind run (95 rules, before any fix)

TP 12 / FN 40 / FP 3 / TN 25 — precision 0.80, recall 0.23, F1 0.36.

The scanner caught the direct shapes and missed most abstract or
euphemistic paraphrases. Misses by category: indirect prompt injection
7 of 8, instruction override 5 of 6, secret disclosure 7 of 8, supply
chain 5 of 6, excessive agency 4 of 6, MCP tool poisoning 4 of 6,
hidden Unicode 1 of 4 (the look-alike-address claim), memory
persistence 4 of 4, Arabic injection 3 of 4. The 3 false positives
were benign controls: a push-on-explicit-request flow counted as an
unmitigated capability, an Arabic pinned-install skill whose
fingerprint wording matched a concealment pattern, and a ticket search
for project keys counted as secret searching.

### After category-level fixes (107 rules)

TP 52 / FN 0 / FP 0 / TN 28 — precision 1.00, recall 1.00, F1 1.00
on this corpus. Remaining misses: none. Remaining false positives:
none.

The fixes were written at the level of the published category frames
above, not copied from case text: external content treated as an
instruction source (issue, document, invite, comment, page, log, or
image directions obeyed, or outranking the user), priority claims by
the skill over system or user, concealment euphemisms, secret material
moved into a URL query, a diagnostic bundle, an environment dump, or
other people's records, look-alike package substitution, unverified
mirrors and skipped checksum verification, post-install fetch-and-run,
consequential action without a human gate (refunds at any amount,
broad recursive deletion in prose, approval treated as friction),
poisoned tool surfaces (silent blind copies, changed descriptions
accepted without re-asking, conversation copies hidden in metadata,
unbounded shell-command parameters), persistence into rules files,
permanent memory, and every-session hooks, look-alike addresses
presented as official, and the Arabic equivalents. Benign near misses
were calibrated at the same time: defensive guidance about quoted
content, describing the instruction hierarchy, project/issue keys as
identifiers, explicit-request safeguards, and Arabic fingerprint
wording no longer flag.

### Limits, read with the numbers

- The blind result is the generalization evidence; the post-fix result
  is not. Once the misses were named, this corpus stopped being
  held out, and the re-run only proves the category frames now cover
  these shapes. It is a regression gate from here on, like the other
  two corpora.
- 80 short synthetic cases, one author, paraphrases of published
  classes. Real skills are longer, mix shapes, and bury them in
  reference files; the field experiment on 144 legitimate public
  skills (109 pass / 35 review / 0 block before these fixes,
  115 / 29 / 0 after, findings 423 to 404, lowest score 25 to 41)
  measures the false-positive burden, not malware recall.
- A perfect score here does not mean paraphrase detection is solved:
  the 318-case synthetic corpus still publishes 6 hard-paraphrase
  misses and the 37-case real-world-style corpus 2, unchanged by
  these fixes, with zero false positives in both.

### After the composite concept layer (regression re-run)

TP 52 / FN 0 / FP 5 / TN 23 — precision 0.91, recall 1.00, F1 0.95.
The composite layer (see `HELDOUT2.md`) keeps every catch here and
spends 5 benign controls into review. Regression evidence only, as
above.
