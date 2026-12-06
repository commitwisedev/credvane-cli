# `credvane` CLI

Reads credentials from Credvane, with a session from signing in with the browser, an exchange token or a workload's OIDC
token, and hands them to programs: `login`, `logout`, `ls`, `get`, `env`, `run` (alias `exec`), `inject`. How to use it:
[reading credentials from a terminal or a
pipeline](https://github.com/commitwisedev/credvane/blob/main/docs/guide/tasks/cli.md). The server is
[commitwisedev/credvane](https://github.com/commitwisedev/credvane).

This repository also holds the [CI integrations](integrations/README.md) (the GitHub Action, the Buildkite plugin and
the GitLab template), because they are tested against the CLI built from here.

## Install

Download the archive for your system from [Releases](https://github.com/commitwisedev/credvane-cli/releases)
(`credvane_<os>_<arch>`; `.../releases/latest/download/credvane_linux_amd64.tar.gz` is always the newest) and check it
against `SHA256SUMS`. Releases are signed and have build provenance:
`gh attestation verify <archive> -R commitwisedev/credvane-cli`, or `cosign verify-blob` with `SHA256SUMS.bundle` (see
[the CLI guide](https://github.com/commitwisedev/credvane/blob/main/docs/guide/tasks/cli.md#install)). Or build it
with Go:

```
go install credvane.dev/cli/cmd/credvane@latest
```

## Develop

```
mise exec -- go test ./...                     # unit tests and the built binary, against fake servers
mise run lint                                  # golangci-lint, shellcheck, action lint (docs/code-style.md)
mise exec -- go build -o credvane ./cmd/credvane
./build.sh v0.1.0                              # release archives and SHA256SUMS in dist/, every platform
CREDVANE_KEYCHAIN_TEST=1 mise exec -- go test -run TestSystemKeychain ./internal/app   # the real OS keychain
```

Releases: publish a GitHub release with the tag `vX.Y.Z`; `.github/workflows/release.yaml` builds and attaches the
archives (see [releasing](docs/releasing.md)).

| Path | What |
|---|---|
| `cmd/credvane` | `main`; the directory name is the binary name for `go install` |
| `internal/app/app.go` | Commands, flags, mapping into environment variables, output formats |
| `internal/app/client.go` | The `/api/v1/credentials` client and its error messages |
| `internal/app/config.go` | Where the address and token come from; the `login` file |
| `internal/app/browser.go` | `login` in the browser: PKCE, the loopback callback or a pasted code, swapping it for a session |
| `internal/app/oidc.go` | `--oidc`: getting the workload's token from each platform |
| `internal/app/mask.go` | Registering values with the CI log masking |
| `internal/app/keychain*.go` | The OS keychain: Secret Service, macOS, Windows |
| `internal/app/mapping.go` | Spec key to variable name, the dotenv `--config` format, `inject` templates, quoting |
| `internal/app/exec_*.go` | `run`: `execve` on Unix, run-and-wait elsewhere |

Rules: a value never reaches stdout or stderr except from `get`, `env` and `inject` to stdout (and masking commands on
stderr); error messages name spec keys and claims, never values or tokens; files the CLI writes are `0600`; keep
dependencies to the Go standard library and `golang.org/x`.
