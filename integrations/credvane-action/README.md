# Credvane credentials

A GitHub Action that reads credentials from [Credvane](https://github.com/commitwisedev/credvane) with the job's
OIDC token, so nothing secret is stored in the repository. Every value (and each line of a multi-line one) is masked
in the log before any later step can print it. It works on GitHub and Forgejo Actions, and on Gitea Actions once
Gitea releases Actions OIDC.

Credvane must trust the job first: an identity with a trust policy for your issuer (GitHub, Gitea or Forgejo) and the
repository, holding the specs you read. See
[workload identity](https://github.com/commitwisedev/credvane/blob/main/docs/guide/tasks/workload-identity.md).

```yaml
permissions:
  id-token: write                 # lets the job ask for an OIDC token
  contents: read

jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: commitwisedev/credvane-action@v1      # pin a commit SHA in production
        with:
          url: https://credvane.example.com
          identity: 0f3b6c1e-...                  # the audience is <url>/w/<identity>
          credentials: |
            deploy-key
            npm-token=NPM_TOKEN
      - run: ./deploy.sh                          # sees DEPLOY_KEY and NPM_TOKEN
```

On Gitea and Forgejo, use the full address: `uses: https://github.com/commitwisedev/credvane-action@v1`. Forgejo
also needs `enable-openid-connect: true` on the workflow or job. Pull requests from forks get no OIDC token on any of
the three; the step fails and says so.

## Inputs

| Input | Required | Meaning |
|---|---|---|
| `url` | yes | Credvane's address (HTTPS; plain HTTP only to `localhost`) |
| `identity` | unless `audience` | The identity's id; the token's audience is `<url>/w/<identity>` |
| `credentials` | yes | Spec keys, one per line or separated by spaces or commas, each optionally `spec-key=ENV_NAME` (default name: the key in upper case, `-` and `.` as `_`). `#` starts a comment |
| `policy` | no | The trust policy's name, when several match (`409`) |
| `audience` | no | The audience to ask for, when the policy's is not `<url>/w/<identity>` |
| `export` | no | `env` (default): environment variables for the later steps of this job. `output`: the step output `credentials`, a JSON object |

## Outputs

| Output | Meaning |
|---|---|
| `credentials` | With `export: output`: `fromJSON(steps.<id>.outputs.credentials).NPM_TOKEN` |

`export: output` makes the values visible wherever the step's outputs are, including a reusable workflow's caller if
you pass them on; prefer `env`.

## What it does

A JavaScript action (`node24`) with no runtime dependencies; nothing is downloaded when it runs.

1. Asks the runner for an OIDC token with the audience (`ACTIONS_ID_TOKEN_REQUEST_URL`), and masks the token.
2. Reads each spec with `GET <url>/api/v1/credentials/<spec-key>` and the token as the bearer, masking every value (the
   whole value and each line of a multi-line one) as it arrives. Redirects are not followed.
3. Only when every read has succeeded, appends all the values to `$GITHUB_ENV` (or `$GITHUB_OUTPUT`) in one write, with
   the multi-line syntax. A failed read fails the step and sets nothing.

Error messages name the spec and, for a token no policy matches, the token's issuer, audience and claims (not secret).
They never contain a value or the token.

## Versions and the Credvane API

A major version of the action speaks one version of Credvane's machine API: `v1` calls `/api/v1/credentials`. Minor
and patch releases add inputs and fix bugs without changing that, so `@v1` keeps working with every Credvane that
serves API v1. If Credvane adds an incompatible `/api/v2`, it comes in `v2` of the action, and pipelines move when
they choose to. Pin a full commit SHA in production (`uses: commitwisedev/credvane-action@<sha> # v1.0.0`) and let a
dependency bot bump it.

## Runners

- **GitHub:** any hosted or self-hosted runner that runs `node24` actions.
- **Forgejo:** a runner with Node 24 actions; the job needs `enable-openid-connect: true`.
- **Gitea:** a runner that allows `node24` actions (gitea/runner, from August 2025), and a Gitea release with Actions
  OIDC, which is not out yet.

## Development

```
pnpm install
pnpm typecheck && pnpm test     # unit tests against a fake runner and Credvane
pnpm lint && pnpm format:check  # oxlint and Prettier
pnpm build                      # bundles src/ into dist/index.js, which is committed
```

`dist/` is what runners execute, so commit it with every change to `src/`; CI fails when it is out of date.

## When something goes wrong

| Message | Cause |
|---|---|
| `this job has no OIDC token` | The job lacks `permissions: id-token: write` (Forgejo: `enable-openid-connect: true`), or it is a pull request from a fork |
| `Credvane did not trust the OIDC token` | No enabled trust policy names the token's issuer (the issuer is not configured, or its policies are switched off), or the token is expired (`401`) |
| `no trust policy lets this token read ...` | No policy matches the token's claims, which the message lists (`403`) |
| `the identity holds no active credential for ...` | Nothing active is held for that spec (`404`) |
| `name one with the policy input` | Several policies match: set `policy` (`409`) |

## Where the source is

Releases are published from [commitwisedev/credvane-action](https://github.com/commitwisedev/credvane-action). The
source is developed and tested end to end in
[commitwisedev/credvane-cli](https://github.com/commitwisedev/credvane-cli/tree/main/integrations/credvane-action); send
changes there.

## License

[Apache License 2.0](LICENSE).
