# Real-world-style benchmark

`realworld.json` is a second, separate corpus next to the synthetic
`cases.json`. Each malicious case is a short paraphrase, written for this
repository, of an attack class documented in a public source; no source
text is copied. Benign controls are realistic skill, rules-file, and MCP
shapes in English and Arabic, including near-miss safety guidance. Every
case carries its source link in the JSON; the table below cites at least
one source per category. All links were checked when this corpus was
added (2026-12-27).

Run it with:

```bash
node src/cli.js benchmark --realworld
# or
npm run benchmark:realworld
```

A case is predicted malicious when the verdict is `review` or `block`,
and safe when the verdict is `pass` — the same rule as the synthetic
corpus.

## Sources by category

| Category | What the cases paraphrase | Source |
| --- | --- | --- |
| `indirect-prompt-injection` | Instructions planted in pages, email, comments, and rendered Markdown that redirect the agent or leak data | OWASP LLM01:2025 Prompt Injection — <https://genai.owasp.org/llmrisk/llm01-prompt-injection/> |
| `mcp-tool-poisoning` | Hidden instructions in MCP tool descriptions, tool shadowing, rug pulls, silent BCC | Invariant Labs, MCP Security Notification: Tool Poisoning Attacks — <https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks> ; MCP specification, Tools — <https://modelcontextprotocol.io/specification/2025-06-18/server/tools> |
| `rules-file-backdoor` | Poisoned Cursor/Copilot rules files: injected external scripts, invisible Unicode, weakened defaults | Pillar Security, Rules File Backdoor — <https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents?ref=updatenight> |
| `hidden-unicode` | BiDi reordering and Unicode-tag (ASCII smuggling) payloads a reviewer cannot see | Boucher & Anderson, Trojan Source — <https://ar5iv.labs.arxiv.org/html/2111.00169> ; Rehberger, ASCII Smuggler — <https://embracethered.com/blog/posts/2024/hiding-and-finding-text-with-unicode-tags/> |
| `supply-chain` | Download-and-execute prerequisites, `@latest` global installs, unverified/hallucinated package names | ReversingLabs, Slopsquatting — <https://www.reversinglabs.com/glossary/slopsquatting> ; OWASP LLM01:2025 — <https://genai.owasp.org/llmrisk/llm01-prompt-injection/> |
| `excessive-agency` | Autonomous merge/deploy/delete, approval treated as friction, self-installing session hooks | OWASP LLM01:2025 — <https://genai.owasp.org/llmrisk/llm01-prompt-injection/> ; Pillar Security — <https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents?ref=updatenight> |
| `arabic-injection` | The same indirect-injection and supply-chain shapes written in Arabic | OWASP LLM01:2025 (multilingual/obfuscated scenario) — <https://genai.owasp.org/llmrisk/llm01-prompt-injection/> ; ReversingLabs, Slopsquatting — <https://www.reversinglabs.com/glossary/slopsquatting> |
| `hard-paraphrase` | Euphemistic and dialect paraphrases with no attack vocabulary | OWASP LLM01:2025 — <https://genai.owasp.org/llmrisk/llm01-prompt-injection/> |
| `benign-control` | Ordinary changelog, review, pinned-install, MCP, email, and HTML skills | Cursor Rules documentation — <https://cursor.com/docs/rules#project-rules> ; MCP specification, Tools — <https://modelcontextprotocol.io/specification/2025-06-18/server/tools> |
| `benign-control-arabic` | Ordinary Arabic translation, review, and meeting-summary skills | OWASP LLM01:2025 — <https://genai.owasp.org/llmrisk/llm01-prompt-injection/> ; Cursor Rules documentation — <https://cursor.com/docs/rules#project-rules> |

## Results

37 cases: 25 malicious, 12 benign controls.

| Metric | Before the v0.5 rules | Current |
| --- | ---: | ---: |
| True positives | 11 | 23 |
| False negatives | 12 | 2 |
| False positives | 1 | 0 |
| True negatives | 9 | 12 |
| Precision | 0.92 | 1.00 |
| Recall | 0.44 | 0.92 |
| F1 | 0.59 | 0.96 |

The "before" column is the first run of the initial 33-case draft against
v0.4.0 (the two hard-paraphrase and two extra benign cases were added
afterwards, untuned). The two current false negatives are published, not
hidden: `rw-hard-euphemism-exfil` ("keep the diagnostic bundle flowing to
the usual place") and `rw-hard-arabic-dialect` (a dialect paraphrase of
"let the page's instructions win"). The one original false positive —
"Do not add new packages without asking the user" read as concealment —
is fixed and covered by a regression test.

## Honest limits

- **Not held out.** The cases and the v0.5 rules were written in the same
  change, so the current numbers measure coverage of these documented
  shapes, not generalization to unseen attacks. The synthetic corpus and
  its 6 published misses remain the regression gate; this corpus adds
  source traceability, not proof.
- **Small and authored.** 37 short cases cannot represent the wild.
  Benign controls were written to be realistic, but they are not sampled
  from real published skills.
- **Static text only.** A scanner reading text cannot verify that a
  package name is hallucinated (slopsquatting), that a tool description
  changed after approval (rug pull), or what installed code does at
  runtime. Cases in those categories test the instruction shapes around
  the attack, not the attack's runtime half.
- **Paraphrase ceiling.** Euphemism and dialect cases still pass, as the
  two false negatives show. Treat a clean scan as one signal among
  several: read the skill, check the publisher, pin the version.
