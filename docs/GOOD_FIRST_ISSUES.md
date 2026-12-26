# Good first issues

Starter tasks that are small, useful, and reviewable. Comment on the issue
you pick so two people do not duplicate work. Every change needs a test;
never commit a real secret — build fake values in tests.

## 1. Add injection phrases for one more language
- Touch: `src/core.js`, `test/is-this-skill-safe.test.js`
- Add instruction-override, approval-bypass, and concealment phrases for one
  language not yet covered, plus a negated safety sentence that must stay clean.

## 2. False-positive fixture: security documentation
- Touch: `benchmark/cases/`, `benchmark/cases.json`
- Add a safe case that documents dangerous commands defensively (for example
  "never run curl | sh") and confirm it passes.

## 3. Playground: shareable verdict summary
- Touch: `docs/index.html`
- Add a copy button that copies verdict, score, and finding counts as plain
  text. No network calls; keep the page dependency-free.

## 4. Benchmark: Arabic safe-writing cases
- Touch: `benchmark/cases/`, `benchmark/cases.json`
- Add ordinary Arabic skills (translation, summarization, review) that must
  pass, so Arabic coverage does not only measure attacks.

## 5. Rule explanation examples
- Touch: `README.md`
- Pick one rule family and add a short before/after example: risky line,
  finding, and the fix a maintainer would apply.

## 6. MCP listing edge case
- Touch: `src/core.js`, `test/is-this-skill-safe.test.js`
- Add a structural check or fixture for a saved MCP listing shape that is
  currently untested, with a safe and an unsafe variant.
