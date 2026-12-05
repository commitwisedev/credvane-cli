# Credvane Buildkite plugin

Reads credentials from [Credvane](https://github.com/commitwisedev/credvane) with the job's Buildkite OIDC token
and exports them for the step's command. Nothing secret is stored in the pipeline. Every value (and each line of a
multi-line one) is added to the agent's redactor before the command starts.

Credvane must trust the job first: an identity with a trust policy for the issuer `https://agent.buildkite.com` that
requires `organization_slug` **and** `pipeline_slug` (every Buildkite customer shares the issuer, and slugs can be
reused; `organization_id` and `pipeline_id` are stable). See
[workload identity](https://github.com/commitwisedev/credvane/blob/main/docs/guide/tasks/workload-identity.md).

```yaml
steps:
  - command: ./deploy.sh                  # sees DEPLOY_KEY and NPM_TOKEN
    plugins:
      - commitwisedev/credvane#v1.0.0:
          url: https://credvane.example.com
          identity: 0f3b6c1e-...          # the audience is <url>/w/<identity>
          credentials:
            - deploy-key
            - npm-token=NPM_TOKEN
```

Write each credential as a string (`npm-token=NPM_TOKEN`), not a map (`npm-token: NPM_TOKEN`): Buildkite turns map
keys into variable names, which loses the spec key's spelling, so the plugin refuses them.

## Configuration

| Option | Required | Meaning |
|---|---|---|
| `url` | yes | Credvane's address |
| `identity` | unless `audience` | The identity's id; the token's audience is `<url>/w/<identity>` |
| `credentials` | yes | A list (or a space-separated string) of spec keys, each optionally `spec-key=ENV_NAME` |
| `policy` | no | The trust policy's name, when several match (`409`) |
| `audience` | no | The audience to ask for, when the policy's is not `<url>/w/<identity>` |
| `cli-version` | no | The CLI release to install |
| `cli-sha256` | no | The archive's expected SHA-256 for the agent's platform, checked instead of the release's `SHA256SUMS` |
| `cli-download-url` | no | A mirror holding the release's archives and `SHA256SUMS` |
| `cli-path` | no | Use this `credvane` binary instead of downloading one |

The `cli-*` options fall back to `CREDVANE_CLI_VERSION`, `CREDVANE_CLI_SHA256`, `CREDVANE_CLI_DOWNLOAD_URL` and
`CREDVANE_CLI_PATH` in the agent's environment, so an agent hook can set them once for every pipeline.

## Requirements

- **buildkite-agent 3.70.0 or later**, for `buildkite-agent redactor add`. Without the redactor the step fails rather
  than read a value it cannot hide.
- `bash`, `tar`, `curl` or `wget`, and `sha256sum` or `shasum` on the agent (or `cli-path` pointing at an installed
  CLI). The CLI is a static binary for Linux and macOS on amd64 and arm64.
- Self-hosted agents are fine: the token proves the pipeline, not the machine.

## What it does

The `environment` hook installs the CLI (checking its SHA-256), then runs
`credvane env --oidc buildkite --identity <identity> <credentials>`. The CLI runs
`buildkite-agent oidc request-token --audience <url>/w/<identity>`, reads each spec, adds every value to the redactor,
and prints `export` lines, which the hook evaluates. A failed read fails the job before the command runs. The hook turns
off `set -x` while it runs and never prints a value.

## Docker

The variables are set in the agent's environment for the step. If the command runs in a container (the Docker or
Docker Compose plugin), pass them through, after this plugin:

```yaml
    plugins:
      - commitwisedev/credvane#v1.0.0:
          url: https://credvane.example.com
          identity: 0f3b6c1e-...
          credentials: [npm-token=NPM_TOKEN]
      - docker#v5.12.0:
          image: node:22
          environment: [NPM_TOKEN]
```

## Development

This repository holds released copies. The source is developed and tested end to end in
[commitwisedev/credvane-cli](https://github.com/commitwisedev/credvane-cli/tree/main/integrations/credvane-buildkite-plugin);
send changes there.

## License

[Apache License 2.0](LICENSE).
