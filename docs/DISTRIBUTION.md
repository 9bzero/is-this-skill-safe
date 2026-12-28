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

## GitHub Action

The repository root is a composite GitHub Action (`action.yml`, branding
`shield` on `green`, author `s`). It is usable today by pinning the
repository directly, as in `examples/github-action.yml`:

```yaml
- uses: 9bzero/is-this-skill-safe@v0.5.0
  with:
    path: .
    fail-on: high
```

CI exercises the action itself against `examples/safe`, including SARIF
output (the `action` job in `.github/workflows/ci.yml`). It assumes Node.js
is on the runner, which GitHub-hosted runners provide.

**Not listed on the GitHub Marketplace yet.** The metadata is ready; the
listing itself is a maintainer step in the GitHub web UI, because it needs
the account owner's Marketplace Developer Agreement and two-factor
authentication:

1. Confirm CI is green on the commit you want to list.
2. Open the repository on GitHub, then **Releases → Draft a new release**
   (opening `action.yml` also shows a banner offering this).
3. Tick **Publish this Action to the GitHub Marketplace**. If it is locked,
   follow the link to accept the GitHub Marketplace Developer Agreement
   first, then return to the release form and re-select the tag.
4. Fix anything the validation checklist flags (name, description,
   branding icon/color, README) until it passes.
5. Choose a primary category (for example **Security** or **Code
   quality**), and optionally a secondary one.
6. Use a fixed semantic-version tag for the release (for example
   `v0.5.0`), not a moving major tag, add a release title and notes, and
   click **Publish release**.
7. Open the resulting Marketplace listing and check the name, icon,
   description, and usage example render as expected.

For later versions, publish a new release the same way with the
Marketplace box ticked, and move the floating major tag (`v0`) to the new
release if you offer one.

## VS Code extension

`editors/vscode/` is a complete extension package: manifest with commands,
settings, activation events and capabilities, README, CHANGELOG, LICENSE,
and `.vscodeignore`. `npx @vscode/vsce package` in that folder succeeds and
produces `is-this-skill-safe-0.1.0.vsix`; packaging first runs
`tools/make-icon.mjs` (the `vscode:prepublish` script) to generate the
256×256 `icon.png` the Marketplace requires, so the repository carries no
binary asset. Run it from source with F5, or install the packaged `.vsix`.

**Not published to the VS Code Marketplace yet.** Two things wait on the
maintainer's own accounts, and neither can be done from this repository:

- The `publisher` field in `editors/vscode/package.json` is the placeholder
  `s`. It must become the real Marketplace publisher ID, which is chosen
  once and cannot be changed later.
- Publishing needs a Marketplace publisher account and a credential
  (an Azure DevOps personal access token, or trusted publishing from
  GitHub Actions). No account or token exists yet.

To publish, as the maintainer:

1. Create the publisher: sign in at
   <https://marketplace.visualstudio.com/manage> with a Microsoft account,
   choose **Create publisher**, and pick the publisher ID and display
   name. The ID is permanent.
2. Put that ID in the `publisher` field of `editors/vscode/package.json`,
   and remove the "not published yet" status notes from
   `editors/vscode/README.md` and `editors/vscode/CHANGELOG.md`.
3. Create the credential: at <https://dev.azure.com>, open **User
   settings → Personal access tokens → New Token**, set the organization
   to **All accessible organizations**, and grant only the **Marketplace
   → Manage** scope. Copy the token once; it is not shown again. Note
   that Microsoft is retiring global Azure DevOps PATs, so for anything
   long-lived prefer trusted publishing from GitHub Actions
   (`vsce publish --oidc`) as described in the VS Code publishing docs:
   <https://code.visualstudio.com/api/working-with-extensions/publishing-extension>
4. Package and check the result before publishing:

   ```bash
   cd editors/vscode
   npx @vscode/vsce package
   ```

5. Publish, either with the token:

   ```bash
   npx @vscode/vsce publish --pat <token>
   ```

   or by uploading the `.vsix` from the publisher management page.
6. Open the Marketplace listing and verify the icon, description,
   commands, and settings render as expected, then install it once from
   the Marketplace to confirm the published build activates.
