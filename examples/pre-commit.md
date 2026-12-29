# pre-commit example

This repository ships `.pre-commit-hooks.yaml`, so any project can gate
skill changes in CI or locally with [pre-commit](https://pre-commit.com):

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/9bzero/is-this-skill-safe
    rev: v0.6.0
    hooks:
      - id: is-this-skill-safe
        args: [--fail-on, high]
```

Generate this file with `is-this-skill-safe init pre-commit --write`.

The hook scans changed Markdown/JSON/YAML/text files and fails the commit
when a finding reaches the configured severity. For a whole installed
set instead of changed files, run `is-this-skill-safe scan-all`.
