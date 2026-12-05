#!/usr/bin/env bash
# Test the CI integrations against stand-ins: a fake Credvane, a fake Actions token endpoint, a fake buildkite-agent
# and a CLI "release" built from this repository. Needs Go, Node 24, Python 3 with PyYAML, bash and sh.
#
#   integrations/test/run.sh
#
# What it covers: the installer (download, checksum, pinned checksum, a bad checksum), the GitHub Action's bundle
# (GITHUB_ENV, the JSON output, masking), the Buildkite hook (exports, redaction, `set -x`), the GitLab template's
# before_script (run with sh), error paths, and that no value reaches a log unmasked. Not covered: a real runner or
# agent, so neither whether a runner honours ::add-mask:: on stderr nor the agent's own redactor.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
integrations="$(dirname "$here")"
repo="$(dirname "$integrations")"
work="$(mktemp -d)"
trap 'kill "${server_pid:-0}" 2> /dev/null || true; rm -rf "$work"' EXIT

failures=0
pass() { echo "ok   $*"; }
fail() {
  echo "FAIL $*"
  failures=$((failures + 1))
}
check() { # description command...
  local what="$1"
  shift
  if "$@"; then pass "$what"; else fail "$what"; fi
}

# Every line of a log that contains a value must be a mask command; GitLab and Buildkite logs must not contain one.
unmasked() { grep -v '^::add-mask::' "$1" | grep -q 's3cret'; }
clean() { ! grep -q 's3cret' "$1"; }
masked_only() { ! unmasked "$1"; }

# --- metadata files parse as YAML (GitHub and Buildkite read them; an unquoted ": " breaks them) ----------------------
for meta in credvane-action/action.yml credvane-buildkite-plugin/plugin.yml gitlab/credvane.gitlab-ci.yml; do
  check "$meta is valid YAML" python3 -c 'import sys, yaml; yaml.safe_load(open(sys.argv[1]))' "$integrations/$meta"
done

# --- copies of the installer ---------------------------------------------------------------------------------------
check "credvane-buildkite-plugin has the same install-cli.sh" \
  cmp -s "$integrations/install-cli.sh" "$integrations/credvane-buildkite-plugin/lib/install-cli.sh"
default_version=$(sed -n 's/^DEFAULT_VERSION=//p' "$integrations/install-cli.sh")
check "the GitLab template installs the same default version ($default_version)" \
  grep -qF "CREDVANE_CLI_VERSION:-$default_version}" "$integrations/gitlab/credvane.gitlab-ci.yml"

# --- a release of the CLI built from source ----------------------------------------------------------------------------
os=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$(uname -m)" in x86_64 | amd64) arch=amd64 ;; *) arch=arm64 ;; esac
version=v9.9.9-test
name="credvane_${version}_${os}_${arch}"
mkdir -p "$work/build/$name" "$work/release"
(cd "$repo" && CGO_ENABLED=0 go build -trimpath \
  -ldflags "-X credvane.dev/cli/internal/app.version=$version" \
  -o "$work/build/$name/credvane" ./cmd/credvane)
tar -C "$work/build" -czf "$work/release/$name.tar.gz" "$name"
(cd "$work/release" && sha256sum -- *.tar.gz > SHA256SUMS)
archive_sha=$(cut -d' ' -f1 "$work/release/SHA256SUMS")

python3 "$here/fake_server.py" "$work/port" "$work/requests.log" "$work/release" &
server_pid=$!
for _ in $(seq 50); do [ -f "$work/port" ] && break; sleep 0.1; done
port=$(cat "$work/port")
base="http://127.0.0.1:$port"
identity=0f3b6c1e-0000-4000-8000-000000000001
audience="$base/w/$identity"

export CREDVANE_CLI_VERSION=$version
export CREDVANE_CLI_DOWNLOAD_URL="$base/release"
# Never pick up the developer's own login.
export CREDVANE_CONFIG="$work/no-login"
unset CREDVANE_URL CREDVANE_TOKEN CREDVANE_OIDC CREDVANE_IDENTITY CREDVANE_AUDIENCE CREDVANE_POLICY CREDVANE_MASK

# --- installer -----------------------------------------------------------------------------------------------------
bin=$(CREDVANE_CLI_DIR="$work/cli" "$integrations/install-cli.sh" 2> "$work/install.err")
check "install-cli.sh installs and prints the binary" test "$bin" = "$work/cli/$name/credvane"
check "the installed binary runs" sh -c "'$bin' version | grep -qF '$version'"
check "install-cli.sh reuses an installed binary" \
  sh -c "CREDVANE_CLI_DOWNLOAD_URL=http://127.0.0.1:1/x CREDVANE_CLI_DIR='$work/cli' '$integrations/install-cli.sh' 2>/dev/null | grep -qF '$bin'"
check "a pinned CREDVANE_CLI_SHA256 is accepted" \
  sh -c "CREDVANE_CLI_SHA256=$archive_sha CREDVANE_CLI_DIR='$work/cli-pinned' '$integrations/install-cli.sh' > /dev/null 2>&1"
if CREDVANE_CLI_SHA256=0000 CREDVANE_CLI_DIR="$work/cli-bad" "$integrations/install-cli.sh" > /dev/null 2> "$work/bad.err"; then
  fail "a wrong checksum is refused"
else
  check "a wrong checksum is refused, and nothing is installed" sh -c "grep -q 'not installing it' '$work/bad.err' && ! test -e '$work/cli-bad/$name'"
fi
if CREDVANE_CLI_VERSION='v1;rm' "$integrations/install-cli.sh" > /dev/null 2>&1; then
  fail "a malformed version is refused"
else
  pass "a malformed version is refused"
fi

# --- GitHub Action: the bundled dist/index.js, run by node as a runner runs it ----------------------------------
# Its unit tests (credvane-action/test, `pnpm test`) cover the details; this runs the committed bundle end to end.
action="$integrations/credvane-action"
gh() { # run the action with a fresh runner environment; inputs as INPUT_<NAME>
  : > "$work/github_env"
  : > "$work/github_output"
  : > "$work/requests.log"
  env GITHUB_ACTIONS=true GITHUB_ENV="$work/github_env" GITHUB_OUTPUT="$work/github_output" \
    ACTIONS_ID_TOKEN_REQUEST_URL="$base/token?api-version=2.0" ACTIONS_ID_TOKEN_REQUEST_TOKEN=runner-token \
    INPUT_URL="$base" INPUT_IDENTITY="$identity" INPUT_EXPORT=env "$@" node "$action/dist/index.js"
}
check "action: action.yml runs dist/index.js on node24" \
  sh -c "grep -q '^  using: node24' '$action/action.yml' && grep -q '^  main: dist/index.js' '$action/action.yml'"

credentials=$'deploy-key\n  ssh-key=SSH_KEY   # the deploy key\n\nquote-key=QUOTED'
if gh INPUT_CREDENTIALS="$credentials" INPUT_POLICY=ci > "$work/gh.log" 2>&1; then
  pass "action (env) succeeds"
else
  fail "action (env) succeeds"
  cat "$work/gh.log"
fi
check "action: the token's audience is <url>/w/<identity>" grep -qx "token aud=$audience" "$work/requests.log"
check "action: ?policy= is sent" grep -qx "read deploy-key policy=ci" "$work/requests.log"
check "action: every value line is masked" sh -c "grep -qx '::add-mask::s3cret-deploy-value' '$work/gh.log' &&
  grep -qx '::add-mask::line-two-s3cret' '$work/gh.log' && grep -qx '::add-mask::line-three-s3cret' '$work/gh.log'"
check "action: no value in the log except mask commands" masked_only "$work/gh.log"
python3 - "$work/github_env" << 'EOF2' && pass "action: GITHUB_ENV holds the values, multi-line intact" || fail "action: GITHUB_ENV holds the values, multi-line intact"
import re, sys
text = open(sys.argv[1]).read()
got = {m[0]: m[2] for m in re.findall(r"^(\w+)<<(\S+)\n(.*?)\n\2$", text, re.S | re.M)}
want = {"DEPLOY_KEY": "s3cret-deploy-value",
        "SSH_KEY": "-----BEGIN KEY-----\nline-two-s3cret\nline-three-s3cret\n-----END KEY-----",
        "QUOTED": "it's $(not) `run`"}
sys.exit(0 if got == want else print(got) or 1)
EOF2

if gh INPUT_CREDENTIALS="deploy-key ssh-key" INPUT_EXPORT=output > "$work/gh.log" 2>&1; then
  python3 - "$work/github_output" << 'EOF2' && pass "action (output): a JSON output" || fail "action (output): a JSON output"
import json, re, sys
m = re.match(r"credentials<<(\S+)\n(.*)\n\1\n$", open(sys.argv[1]).read(), re.S)
v = json.loads(m.group(2))
sys.exit(0 if v["DEPLOY_KEY"] == "s3cret-deploy-value" and v["SSH_KEY"].count("\n") == 3 else 1)
EOF2
  check "action (output): no value in the log except mask commands" masked_only "$work/gh.log"
  check "action (output): GITHUB_ENV untouched" test ! -s "$work/github_env"
else
  fail "action (output) succeeds"
  cat "$work/gh.log"
fi

if gh INPUT_CREDENTIALS="deploy-key missing-key" > "$work/gh.log" 2>&1; then
  fail "action: a missing credential fails the step"
else
  check "action: a missing credential fails the step, writes nothing" \
    sh -c "grep -q '^::error::.*missing-key' '$work/gh.log' && test ! -s '$work/github_env'"
  check "action: the failure leaks nothing" masked_only "$work/gh.log"
fi
if gh ACTIONS_ID_TOKEN_REQUEST_URL= INPUT_CREDENTIALS=deploy-key > "$work/gh.log" 2>&1; then
  fail "action: a job without id-token: write says so"
else
  check "action: a job without id-token: write says so" grep -q 'id-token: write' "$work/gh.log"
fi

# --- Buildkite plugin ----------------------------------------------------------------------------------------------
mkdir -p "$work/agent-bin"
cat > "$work/agent-bin/buildkite-agent" << EOF
#!/bin/sh
case "\$1 \$2" in
  "oidc request-token")
    [ "\$3" = --audience ] || exit 2
    echo "token aud=\$4" >> "$work/requests.log"
    python3 -c 'import base64,json,sys
e=lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b"=").decode()
print(e({"alg":"RS256"})+"."+e({"iss":"https://agent.buildkite.com","aud":sys.argv[1],"pipeline_slug":"deploy"})+".c2ln")' "\$4"
    ;;
  "redactor add")
    { cat; echo; echo "--"; } >> "$work/redacted"
    ;;
  *) exit 2 ;;
esac
EOF
chmod +x "$work/agent-bin/buildkite-agent"
hook="$integrations/credvane-buildkite-plugin/hooks/environment"

# Source the hook as the agent does, with `set -x` on, then write the environment to a file without tracing.
bk() {
  : > "$work/redacted"
  : > "$work/requests.log"
  rm -f "$work/bk-env.json"
  env -u BUILDKITE_PLUGIN_CREDVANE_CREDENTIALS PATH="$work/agent-bin:$PATH" BUILDKITE=true \
    CREDVANE_CLI_DIR="$work/cli" BUILDKITE_PLUGIN_CREDVANE_URL="$base" \
    BUILDKITE_PLUGIN_CREDVANE_IDENTITY="$identity" "$@" \
    bash -c 'set -x; source "$1"; status=$?; case $- in *x*) xtrace=restored ;; esac; { set +x; } 2>/dev/null
      [ -z "${xtrace:-}" ] || echo "xtrace restored" >&2
      python3 -c "import json,os,sys; json.dump({k: os.environ.get(k) for k in [\"DEPLOY_KEY\",\"SSH_KEY\",\"QUOTED\"]}, open(sys.argv[1],\"w\"))" "$2"
      exit $status' _ "$hook" "$work/bk-env.json"
}

if bk BUILDKITE_PLUGIN_CREDVANE_CREDENTIALS_0=deploy-key BUILDKITE_PLUGIN_CREDVANE_CREDENTIALS_1=ssh-key=SSH_KEY \
  BUILDKITE_PLUGIN_CREDVANE_CREDENTIALS_2=quote-key=QUOTED > "$work/bk.log" 2>&1; then
  pass "buildkite hook succeeds"
else
  fail "buildkite hook succeeds"
  cat "$work/bk.log"
fi
python3 - "$work/bk-env.json" << 'EOF' && pass "buildkite hook: exports the values, multi-line intact" || fail "buildkite hook: exports the values, multi-line intact"
import json, sys
v = json.load(open(sys.argv[1]))
sys.exit(0 if v == {"DEPLOY_KEY": "s3cret-deploy-value",
                    "SSH_KEY": "-----BEGIN KEY-----\nline-two-s3cret\nline-three-s3cret\n-----END KEY-----",
                    "QUOTED": "it's $(not) `run`"} else print(v) or 1)
EOF
check "buildkite hook: the token's audience is <url>/w/<identity>" grep -qx "token aud=$audience" "$work/requests.log"
check "buildkite hook: every value and each of its lines is redacted" sh -c "grep -qx 's3cret-deploy-value' '$work/redacted' &&
  grep -qx 'line-two-s3cret' '$work/redacted' && grep -qx -- '-----BEGIN KEY-----' '$work/redacted'"
check "buildkite hook: nothing in the log, even with set -x" clean "$work/bk.log"
check "buildkite hook: set -x is restored afterwards" grep -q "xtrace restored" "$work/bk.log"

bk BUILDKITE_PLUGIN_CREDVANE_CREDENTIALS="deploy-key quote-key=QUOTED" > "$work/bk.log" 2>&1 &&
  check "buildkite hook: credentials as one string" grep -q '"DEPLOY_KEY": "s3cret-deploy-value"' "$work/bk-env.json" ||
  fail "buildkite hook: credentials as one string"
if bk BUILDKITE_PLUGIN_CREDVANE_CREDENTIALS_0_NPM_TOKEN=NPM_TOKEN > "$work/bk.log" 2>&1; then
  fail "buildkite hook: a map entry is refused"
else
  check "buildkite hook: a map entry is refused" grep -q 'not a map' "$work/bk.log"
fi
if bk BUILDKITE_PLUGIN_CREDVANE_CREDENTIALS_0=deploy-key BUILDKITE_PLUGIN_CREDVANE_CREDENTIALS_1=missing-key \
  > "$work/bk.log" 2>&1; then
  fail "buildkite hook: a missing credential fails the job"
else
  check "buildkite hook: a missing credential fails, exports nothing" \
    sh -c "grep -q missing-key '$work/bk.log' && test ! -e '$work/bk-env.json'"
  check "buildkite hook: the failure leaks nothing" clean "$work/bk.log"
fi
if bk BUILDKITE_PLUGIN_CREDVANE_CREDENTIALS_0=deploy-key PATH="/usr/bin:/bin" > "$work/bk.log" 2>&1; then
  fail "buildkite hook: no buildkite-agent fails"
else
  check "buildkite hook: no buildkite-agent fails" grep -q 'buildkite-agent is not on PATH' "$work/bk.log"
fi

# --- GitLab template -----------------------------------------------------------------------------------------------
python3 - "$integrations/gitlab/credvane.gitlab-ci.yml" "$work/gitlab.sh" << 'EOF'
import sys, yaml
doc = yaml.safe_load(open(sys.argv[1]))
assert set(doc) == {".credvane:read"}, "the template defines only hidden jobs"
with open(sys.argv[2], "w") as f:
    f.write("\n".join(doc[".credvane:read"]["before_script"]))
EOF
gitlab_token=$(python3 -c 'import base64,json,sys
e=lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b"=").decode()
print(e({"alg":"RS256"})+"."+e({"iss":"https://gitlab.example.com","aud":sys.argv[1]})+".c2ln")' "$audience")
gl() { # run the before_script with sh -e (as GitLab does), then write the environment
  : > "$work/requests.log"
  # A GitLab job has no other platform's variables. Without this, running these tests on GitHub Actions makes the CLI
  # register values with GitHub's log masking (::add-mask::), which is right on GitHub and wrong here.
  env -u GITHUB_ACTIONS -u GITEA_ACTIONS -u FORGEJO_ACTIONS -u BUILDKITE \
    GITLAB_CI=true CREDVANE_ID_TOKEN="$gitlab_token" CREDVANE_URL="$base" TMPDIR="$work/gl-tmp" "$@" \
    sh -ec ". '$work/gitlab.sh'
      python3 -c 'import json,os,sys; json.dump({k: os.environ.get(k) for k in [\"DEPLOY_KEY\",\"SSH_KEY\"]}, open(sys.argv[1],\"w\"))' '$work/gl-env.json'"
}
mkdir -p "$work/gl-tmp"
if gl CREDVANE_CREDENTIALS="deploy-key ssh-key=SSH_KEY" > "$work/gl.log" 2>&1; then
  pass "gitlab template succeeds"
else
  fail "gitlab template succeeds"
  cat "$work/gl.log"
fi
python3 - "$work/gl-env.json" << 'EOF' && pass "gitlab template: exports the values, multi-line intact" || fail "gitlab template: exports the values, multi-line intact"
import json, sys
v = json.load(open(sys.argv[1]))
sys.exit(0 if v == {"DEPLOY_KEY": "s3cret-deploy-value",
                    "SSH_KEY": "-----BEGIN KEY-----\nline-two-s3cret\nline-three-s3cret\n-----END KEY-----"} else 1)
EOF
check "gitlab template: installed the CLI from the release" test -x "$work/gl-tmp/credvane-cli/$version/$name/credvane"
check "gitlab template: nothing in the log" clean "$work/gl.log"
if gl CREDVANE_CREDENTIALS="deploy-key missing-key" > "$work/gl.log" 2>&1; then
  fail "gitlab template: a missing credential fails the job"
else
  check "gitlab template: a missing credential fails the job" grep -q missing-key "$work/gl.log"
  check "gitlab template: the failure leaks nothing" clean "$work/gl.log"
fi
if gl CREDVANE_CLI_PATH="$bin" CREDVANE_ID_TOKEN= CREDVANE_CREDENTIALS=deploy-key > "$work/gl.log" 2>&1; then
  fail "gitlab template: no id_tokens says so"
else
  check "gitlab template: no id_tokens says so" grep -q 'id_tokens' "$work/gl.log"
fi

# --- a minimal image: busybox sh and wget, no bash or curl (CREDVANE_TEST_ALPINE=1, needs Docker) ----------------
if [ "${CREDVANE_TEST_ALPINE:-}" = 1 ]; then
  alpine() {
    docker run --rm --network host -v "$integrations:/integrations:ro" -v "$work:/work:ro" \
      -e CREDVANE_CLI_VERSION="$version" -e CREDVANE_CLI_DOWNLOAD_URL="$base/release" \
      -e GITLAB_CI=true -e CREDVANE_ID_TOKEN="$gitlab_token" -e CREDVANE_URL="$base" \
      -e CREDVANE_CREDENTIALS="deploy-key ssh-key=SSH_KEY" alpine:3.24 sh -ec "$1"
  }
  check "alpine: install-cli.sh with busybox sh and wget" \
    sh -c "$(declare -f alpine); $(declare -p integrations work version base gitlab_token); alpine 'command -v curl && exit 1; /integrations/install-cli.sh | grep -q credvane' > '$work/alpine.log' 2>&1"
  check "alpine: the GitLab before_script with busybox sh" \
    sh -c "$(declare -f alpine); $(declare -p integrations work version base gitlab_token); alpine '. /work/gitlab.sh; test \"\$DEPLOY_KEY\" = s3cret-deploy-value; test \$(printf %s \"\$SSH_KEY\" | wc -l) = 3' >> '$work/alpine.log' 2>&1"
  check "alpine: nothing in the log" clean "$work/alpine.log"
fi

echo
if [ "$failures" -ne 0 ]; then
  echo "$failures failed"
  exit 1
fi
echo "all passed"
