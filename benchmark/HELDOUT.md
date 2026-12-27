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

First blind run: pending at seal time; reported here after the run,
with misses named, before any fix is described.
