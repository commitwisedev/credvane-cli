# Releasing

## The CLI

`./build.sh [version]` builds Linux, macOS and Windows (amd64 and arm64) into `dist/` as archives with `SHA256SUMS`;
`PLATFORMS="linux/amd64" ./build.sh` builds fewer. Archives are named `credvane_<os>_<arch>`, without the version, so
`https://github.com/commitwisedev/credvane-cli/releases/latest/download/<archive>` always fetches the newest release
(the website links to it). Releases up to v0.1.0 had the version in the name; the installers in `integrations/` know
both. CI (`.github/workflows/ci.yaml`) runs it on every change.

To release, publish a GitHub release whose tag is `vX.Y.Z` (**Releases → Draft a new release**, or
`gh release create vX.Y.Z --target main --generate-notes`). `.github/workflows/release.yaml` then tests the CLI at that
tag, builds it, attests the archives' build provenance, signs `SHA256SUMS` with Sigstore, and attaches the archives,
`SHA256SUMS` and `SHA256SUMS.bundle` to the release. Notes:

- Signing is keyless: the workflow's GitHub OIDC identity is the signer, so there is no key or secret to manage. A
  verifier checks that the signature came from `.github/workflows/release.yaml` in this repository. Renaming or moving
  that workflow changes the identity, so update the verify commands in the docs with it.

- Go resolves the module (`credvane.dev/cli`) from the same `vX.Y.Z` tags, so `go install …@v0.1.0` works once the
  tag exists. The vanity path needs the `go-import` page on credvane.dev (in the website repository).
- A draft release does nothing until it is published. Mark a version such as `v0.2.0-rc.1` as a pre-release yourself.
- To build again for a release that exists (a failed run, say), run the workflow by hand: **Actions → release → Run
  workflow** with the tag, or `gh workflow run release.yaml -f tag=vX.Y.Z`. Assets already on the release are replaced,
  and are signed and attested again.
- Pushing a tag alone does not release anything.

## The CI integrations

The wrappers in `integrations/` are developed and tested here (`integrations/test/run.sh`; see
[integrations/README.md](../integrations/README.md)). The action and the Buildkite plugin are released from
repositories of their own, because GitHub and Buildkite resolve them only at a repository's root:
[commitwisedev/credvane-action](https://github.com/commitwisedev/credvane-action) and
[commitwisedev/credvane-buildkite-plugin](https://github.com/commitwisedev/credvane-buildkite-plugin).

1. For the action: set `version` in its `package.json`, run `pnpm build`, and commit `dist/`. A change that needs a new
   Credvane API version is a new major version. For the plugin and the template: release the CLI first if they need a
   new one, and set `DEFAULT_VERSION` in `integrations/install-cli.sh` (copy it to the plugin) and the default in the
   GitLab template to it.
2. Copy the directory to its repository, for example
   `rsync -a --delete --exclude .git --exclude .github --exclude LICENSE --exclude .gitignore --exclude node_modules
   integrations/credvane-action/ ../credvane-action/`. Commit there on a branch and open a pull request: `main`
   takes changes only through pull requests, and the action's CI must pass. The release repositories keep their own
   CI, licence and `.gitignore`.
3. Once it is merged, tag the merge commit (`v1.0.0`) and move the major tag (`v1`) for the action; the plugin is
   referenced by full version (`#v1.0.0`).

The GitLab template needs no copy: pipelines `include` it from this repository by CLI release tag.
