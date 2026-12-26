# Contributing

Thanks for helping make skill reviews sharper.

## Adding a rule

1. Add the rule to `src/core.js` with a stable kebab-case id, a severity,
   a plain-language message, and a concrete fix.
2. Add a test in `test/is-this-skill-safe.test.js` with a realistic synthetic
   example. Never commit a real secret, token, or private key — build
   fake values in the test when you need one.
3. Check that negated safety guidance ("never do X") does not trigger
   semantic rules, and that the bundled `SKILL.md` and
   `examples/safe` still scan clean.
4. Run `npm test` and `npm run sync:playground` so the playground copy
   of the scanner stays in sync.

## Reporting false positives

Open an issue with the smallest snippet that triggers the finding and a
note on why it is legitimate in context. Redact anything sensitive first.
