package app

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"
)

// KubernetesTokenPath is where `--oidc auto` looks for a projected service account token (the path the identity
// page's Kubernetes snippet mounts).
const KubernetesTokenPath = "/var/run/secrets/credvane/token"

// GitLabTokenVariable is the id_tokens variable `--oidc gitlab` reads unless named (`--oidc env:NAME`).
const GitLabTokenVariable = "CREDVANE_ID_TOKEN"

// workload builds a client that presents the workload's own OIDC token.
func (c *conn) workload(u, mode string) (*Client, error) {
	if c.tokenLiteral != "" || c.tokenFile != "" {
		return nil, usagef("--oidc and an exchange token (--token, --token-file) cannot be used together")
	}
	base, err := NewClient(u, "")
	if err != nil {
		return nil, err
	}
	audience := firstNonEmpty(c.audience, c.env(EnvAudience))
	if audience == "" {
		if id := firstNonEmpty(c.identity, c.env(EnvIdentity)); id != "" {
			audience = base.base.String() + "/w/" + id
		}
	}
	if mode == "auto" {
		if mode, err = c.detect(); err != nil {
			return nil, err
		}
	}
	c.warnUnusedAudience(mode)
	token, err := c.platformToken(mode, audience)
	if err != nil {
		return nil, err
	}
	if !looksLikeJWT(token) {
		return nil, fmt.Errorf("--oidc %s did not give a JWT", mode)
	}
	base.token = token
	base.workload = true
	base.policy = firstNonEmpty(c.policy, c.env(EnvPolicy))
	return base, nil
}

// warnUnusedAudience says so when an audience was given for a token that is already issued (gitlab, env:, file:): it
// carries the audience it was issued with, and the one asked for here cannot change that.
func (c *conn) warnUnusedAudience(mode string) {
	if mode != "gitlab" && !strings.HasPrefix(mode, "env:") && !strings.HasPrefix(mode, "file:") {
		return
	}
	var given string
	switch {
	case c.audience != "":
		given = "--audience"
	case c.env(EnvAudience) != "":
		given = "$" + EnvAudience
	case c.identity != "":
		given = "--identity"
	default:
		return
	}
	where := "where the token is issued"
	if mode == "gitlab" {
		where = "in the job's id_tokens (aud:)"
	}
	fmt.Fprintf(c.sys.Stderr, "warning: %s is not used with --oidc %s: that token is already issued, with its own "+
		"audience. Set the audience %s, and the same one in the trust policy.\n", given, mode, where)
}

// detect picks the platform from the environment its runner sets.
func (c *conn) detect() (string, error) {
	switch {
	case c.env("ACTIONS_ID_TOKEN_REQUEST_URL") != "":
		return "github", nil
	case c.env("GITHUB_ACTIONS") == "true" || c.env("GITEA_ACTIONS") == "true" || c.env("FORGEJO_ACTIONS") == "true":
		return "", errors.New(noActionsToken)
	case c.env("BUILDKITE") == "true":
		return "buildkite", nil
	case c.env("GITLAB_CI") == "true":
		return "gitlab", nil
	}
	if _, err := os.Stat(KubernetesTokenPath); err == nil {
		return "file:" + KubernetesTokenPath, nil
	}
	return "", errors.New("--oidc auto found no workload token: not GitHub, Gitea or Forgejo Actions, Buildkite or " +
		"GitLab CI, and no " + KubernetesTokenPath + "; name one with --oidc github|buildkite|gitlab|env:VAR|file:PATH")
}

const noActionsToken = "this job has no OIDC token: give it `permissions: id-token: write` (Forgejo: " +
	"`enable-openid-connect: true`). Pull requests from forks never get one"

func (c *conn) platformToken(mode, audience string) (string, error) {
	needAudience := func() error {
		if audience == "" {
			return usagef("--oidc %s asks the platform for a token, so it needs the audience: pass --identity "+
				"(the audience is <url>/w/<identity>) or --audience", mode)
		}
		return nil
	}
	switch {
	case mode == "github":
		if err := needAudience(); err != nil {
			return "", err
		}
		return githubToken(c.env("ACTIONS_ID_TOKEN_REQUEST_URL"), c.env("ACTIONS_ID_TOKEN_REQUEST_TOKEN"), audience)
	case mode == "buildkite":
		if err := needAudience(); err != nil {
			return "", err
		}
		return buildkiteToken(audience)
	case mode == "gitlab":
		return envToken(c.env, GitLabTokenVariable,
			"in .gitlab-ci.yml, add `id_tokens: "+GitLabTokenVariable+": aud: <the policy's audience>` to the job")
	case strings.HasPrefix(mode, "env:"):
		return envToken(c.env, strings.TrimPrefix(mode, "env:"), "")
	case strings.HasPrefix(mode, "file:"):
		path := strings.TrimPrefix(mode, "file:")
		t, err := c.readTokenFile(path)
		if err != nil {
			return "", err
		}
		return t, nil
	}
	return "", usagef("--oidc is auto, github, buildkite, gitlab, env:VAR or file:PATH, not %q", mode)
}

func envToken(env func(string) string, name, hint string) (string, error) {
	t := strings.TrimSpace(env(name))
	if t == "" {
		msg := "$" + name + " is empty"
		if hint != "" {
			msg += ": " + hint
		}
		return "", errors.New(msg)
	}
	return t, nil
}

// githubToken asks the Actions runner (GitHub, Gitea, Forgejo) for a token with the audience.
func githubToken(requestURL, requestToken, audience string) (string, error) {
	if requestURL == "" || requestToken == "" {
		return "", errors.New(noActionsToken)
	}
	u, err := url.Parse(requestURL)
	if err != nil {
		return "", fmt.Errorf("ACTIONS_ID_TOKEN_REQUEST_URL is not a URL")
	}
	q := u.Query()
	q.Set("audience", audience)
	u.RawQuery = q.Encode()
	req, _ := http.NewRequest(http.MethodGet, u.String(), nil)
	req.Header.Set("Authorization", "bearer "+requestToken)
	req.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("asking the runner for an OIDC token: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the runner refused an OIDC token (%d)", resp.StatusCode)
	}
	var v struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(body, &v); err != nil || v.Value == "" {
		return "", errors.New("the runner's OIDC answer had no token")
	}
	return v.Value, nil
}

// buildkiteToken asks the Buildkite agent for a token with the audience.
func buildkiteToken(audience string) (string, error) {
	path, err := exec.LookPath("buildkite-agent")
	if err != nil {
		return "", errors.New("buildkite-agent is not on PATH")
	}
	var out, errOut bytes.Buffer
	cmd := exec.Command(path, "oidc", "request-token", "--audience", audience)
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("buildkite-agent oidc request-token failed: %w: %s", err,
			strings.TrimSpace(errOut.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

func looksLikeJWT(t string) bool {
	return strings.Count(t, ".") == 2 && !strings.HasPrefix(t, tokenPrefix)
}

// describeClaims summarises a JWT's issuer, audience and claims, which are not secret, so a person can see why no
// trust policy matched. The signature is not checked: this is only for the message.
func describeClaims(jwt string) string {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims map[string]any
	if json.Unmarshal(raw, &claims) != nil {
		return ""
	}
	skip := map[string]bool{"exp": true, "iat": true, "nbf": true, "jti": true}
	keys := make([]string, 0, len(claims))
	for k := range claims {
		if !skip[k] {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		rank := func(k string) int {
			switch k {
			case "iss":
				return 0
			case "aud":
				return 1
			case "sub":
				return 2
			}
			return 3
		}
		if rank(keys[i]) != rank(keys[j]) {
			return rank(keys[i]) < rank(keys[j])
		}
		return keys[i] < keys[j]
	})
	var b strings.Builder
	for _, k := range keys {
		v, _ := json.Marshal(claims[k])
		fmt.Fprintf(&b, "\n  %s=%s", k, v)
	}
	return b.String()
}
