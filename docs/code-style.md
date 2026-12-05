# Code style

How code in this repository is written, and the checks that hold it there.

```
mise run lint      # golangci-lint, shellcheck, and oxlint and Prettier for the action; CI runs the same
mise run format    # gofmt and goimports, and Prettier for the action
```

## Go

| Rule | Checked by |
|---|---|
| `gofmt` and `goimports` formatting | golangci-lint (formatters) |
| Errors are checked; a written file is closed with its error checked | errcheck |
| Errors are wrapped with `%w`, so callers can inspect them | errorlint |
| HTTP response bodies are closed | bodyclose |
| `go vet`, staticcheck, unused code, misspellings, gosec | golangci-lint |

The settings are in `.golangci.yml`, with the reason for every rule turned off. Beyond the tools:

- **Standard library and `golang.org/x` only.** The CLI handles credentials; every dependency is something to trust.
- **No value in output, except where asked for.** A value reaches stdout only from `get`, `env` and `inject`, and is
  registered with the CI's log masking first. Error messages name spec keys and claims, never values or tokens.
- **Files the CLI writes are `0600`**, written to a temporary file and renamed into place.
- **Error messages are sentences that say what to do**, and may start with "Credvane".
- **Tests** run the built binary against fake servers where behaviour is visible from outside (`cmd/credvane`), and
  test functions directly otherwise.

## Shell (the Buildkite plugin, the GitLab template, the installer)

- POSIX `sh` where it runs on someone else's agent (`install-cli.sh`, the GitLab template), `bash` only for the
  Buildkite hook. `set -eu`; quote every expansion; `${var:?}` before `rm -rf`.
- Never `set -x` while values are in variables, and never print a value.
- `shellcheck -S warning` passes on every script.

## TypeScript (the GitHub Action)

- Prettier (`.prettierrc.json`): 120 characters, single quotes, no semicolons, trailing commas.
- oxlint (`.oxlintrc.json`): `===`, no unused variables, rethrown errors keep their `cause`.
- No runtime dependencies: `dist/index.js` is everything the action runs.

## Markdown

Lines up to 120 characters, except tables and code; bare URLs go in `<...>` (markdownlint,
`.markdownlint-cli2.jsonc`).

## Commits

Imperative subjects ("Add ...", "Fix ..."), and a body that says what changed and why.
