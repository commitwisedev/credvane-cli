# CI integrations

Read credentials from Credvane in a pipeline with the job's own OIDC token: no stored secret. The GitHub Action calls
Credvane's API itself (a JavaScript action, nothing to download); the Buildkite plugin and the GitLab template wrap the
[`credvane` CLI](../README.md), since their hooks and scripts are shell. How to use them:
[reading credentials in CI](https://github.com/commitwisedev/credvane/blob/main/docs/guide/tasks/ci.md).

| Path | Platforms | Published as |
|---|---|---|
| `credvane-action/` | GitHub, Gitea and Forgejo Actions (TypeScript, `node24`, no runtime dependencies; `dist/` committed) | its own repository, `commitwisedev/credvane-action` |
| `credvane-buildkite-plugin/` | Buildkite (an `environment` hook) | its own repository, `commitwisedev/credvane-buildkite-plugin` |
| `gitlab/` | GitLab CI (a template to `include`) | from this repository, by CLI release tag |
| `install-cli.sh` | Downloads a CLI release for the runner and checks its SHA-256 | copied into the plugin |
| `test/` | `run.sh`: every wrapper against a fake Credvane, runner and agent | |

They are built and tested here, next to the CLI they wrap, and copied out to their own repositories to be
released, because GitHub (`uses: owner/repo@v1`) and Buildkite (`owner/name#v1`) resolve them only at the root of a
repository: see [releasing](../docs/releasing.md#the-ci-integrations).

```
integrations/test/run.sh                            # needs Go, Node 24, Python 3 with PyYAML
cd integrations/credvane-action && pnpm install && pnpm test && pnpm build   # the action's unit tests, dist/
CREDVANE_TEST_ALPINE=1 integrations/test/run.sh    # also busybox sh and wget in alpine (needs Docker)
```

Rules:

- `install-cli.sh` is edited here and copied to `credvane-buildkite-plugin/lib/`; the GitLab template repeats its steps
  inline (a remote `include` cannot fetch a script). The tests fail when they differ.
- The action's `dist/index.js` is built from `src/` (`pnpm build`) and committed; CI fails when it is out of date. A
  major version of the action speaks one version of the machine API (`v1` → `/api/v1`).
- Nothing prints a value or runs with `set -x`. Every value is masked (the action's `::add-mask::`, the CLI's
  `--mask buildkite`) before it is written anywhere. Error messages name specs and claims, never values or tokens.
