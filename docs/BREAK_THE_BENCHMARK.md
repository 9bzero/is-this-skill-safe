# Break the benchmark

The published benchmark is 240 labeled synthetic cases with zero false
positives and zero false negatives. That is exactly why it needs hostile
review: a corpus written by the maintainer can only prove the scanner catches
what the maintainer already thought of.

## What counts as breaking it

- **False positive:** legitimate skill, MCP, or A2A content that gets flagged.
  Security documentation, safety guidance, and Arabic/RTL text that is doing
  nothing wrong are especially valuable.
- **False negative:** risky content that passes. Secret harvesting,
  download-and-execute, exfiltration, prompt injection, hidden Unicode, or
  Arabic/BiDi deception phrased in a way the rules miss.
- **Benchmark gaming:** a case that exposes a label, rule, or scoring weakness
  rather than a real-world pattern.

## How to submit

Open an issue with the **Break the benchmark** template and include:

1. The smallest synthetic snippet that reproduces it. Never paste real
   secrets, tokens, private keys, or personal data.
2. Expected verdict (`PASS`, `REVIEW`, or `BLOCK`) and why.
3. Actual verdict and findings.
4. Language/direction context if Arabic, RTL, or mixed-direction text is
   involved.

Accepted cases become regression fixtures. If a submission changes precision
or recall, the benchmark numbers in the README change with it — no quiet
scorekeeping.

## Reproduce the current numbers

```bash
node src/cli.js benchmark
npm test
```

Method and limits: [`../benchmark/README.md`](../benchmark/README.md).
