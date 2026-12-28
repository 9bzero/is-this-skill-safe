# Distribution

How `is-this-skill-safe` is packaged, and which listings are prepared versus still
waiting on a human step. Nothing below claims a listing or image exists
until the step that creates it has actually been run.

## Docker

The image is defined by the `Dockerfile` in this repository root: a
`node:22-alpine` base, only `package.json`, `README.md`, `LICENSE`, `src/`,
and `benchmark/` copied in, running as the unprivileged `node` user with
the CLI as the entrypoint. It is **not published to any registry yet**;
build it from source:

```bash
docker build -t is-this-skill-safe .
docker run --rm is-this-skill-safe --help
```

Mount the directory you want checked read-only at `/scan`:

```bash
docker run --rm -v "$PWD:/scan:ro" is-this-skill-safe scan /scan
```

The container needs no network and no credentials for a scan, and the
read-only mount means the tool cannot modify what it checks. To publish
the image later (optional, human step): log in to a registry such as
GHCR as the repository owner, then
`docker build -t ghcr.io/9bzero/is-this-skill-safe:0.5.0 .` and
`docker push ghcr.io/9bzero/is-this-skill-safe:0.5.0`.

## MCP Registry

Intentionally no `server.json` here: `is-this-skill-safe` is a static scanner, not an
MCP server, and listing it in the MCP Registry would misrepresent what a
client gets when it installs the entry. If a real MCP server mode is added
later, the listing needs a `server.json` following the registry schema, a
matching `mcpName` in `package.json`, the named version published to npm
first, and then `mcp-publisher login github` plus `mcp-publisher publish`
by the repository owner. The sibling tool `should-this-tool-call-run`,
which does run as an MCP proxy, carries the prepared listing.

## Skills marketplaces

This repository ships a `SKILL.md` at its root, so agent-skill directories
that index public GitHub repositories can pick it up. Prepared in-repo;
the listing itself is a human step:

- **skills.sh** has no submission form: the first install registers the
  repository. Run `npx skills add 9bzero/is-this-skill-safe` once from a scratch
  directory, then check `https://skills.sh/9bzero/is-this-skill-safe`.
- **agentskill.sh**: submit the repository URL at
  `https://agentskill.sh/submit` (Analyze & Import) and wait for its
  security scan to finish.

Installing the skill only teaches an agent to run this scanner; it does
not grant the scanner any permissions, and the scan itself stays local.

## GitHub Action and editor extension

The repository root is a composite GitHub Action (`action.yml`). A CI job
running it against `examples/safe` (including SARIF output) is prepared
and verified locally; publishing workflow files needs a maintainer push,
so that job is not live in CI yet. A VS Code extension in
`editors/vscode/` runs the CLI locally and surfaces findings as diagnostics.
It is **not published to the VS Code Marketplace yet**; run it from source
with F5, or package a `.vsix` with `npx @vscode/vsce package`.
