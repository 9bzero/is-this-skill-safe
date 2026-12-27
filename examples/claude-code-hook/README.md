# Claude Code hook example

Block a session from starting when an installed skill looks unsafe.
Claude Code `SessionStart` hooks run a command; a non-zero exit surfaces
the output to the user.

Generate it with `is-this-skill-safe init claude-code --write`, or add to
`.claude/settings.json` (project) or `~/.claude/settings.json` manually:

```json
{
  "hooks": {
    "SessionStart": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "npx -y is-this-skill-safe@0.5.0 scan-all --fail-on high"
          }
        ]
      }
    ]
  }
}
```

`scan-all` with no roots checks `~/.claude/skills` plus local
`.agents/skills`, `.claude/skills`, `.codex/skills`, and
`.cursor/skills`, scanning each skill's whole folder. Exit code 1 means
at least one finding reached the `--fail-on` severity; the summary table
names the skill. Use `--format markdown` if you pipe the output into a
report, or pass explicit roots: `scan-all ~/.claude/skills ./vendor/skills`.

This is a gate, not a proof of safety: review flagged skills before
removing or accepting them (see `--ignore-file` for reviewed findings).
