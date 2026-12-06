package app

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// jwt makes an unsigned token with the claims; the fake server only compares it.
func jwt(claims map[string]any) string {
	b, _ := json.Marshal(claims)
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256"}`)) + "." + enc(b) + ".sig"
}

var ciToken = jwt(map[string]any{"iss": "https://token.actions.githubusercontent.com", "aud": "x",
	"sub": "repo:example-org/api:ref:refs/heads/main", "repository": "example-org/api", "exp": 1})

// workloadServer accepts ciToken, records the policy it was sent, and answers 403 for the spec
// "other-api" and 409 for "ambiguous" unless a policy is named.
type workloadServer struct {
	*httptest.Server
	policy string
}

func newWorkloadServer(t *testing.T) *workloadServer {
	ws := &workloadServer{}
	ws.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws.policy = r.URL.Query().Get("policy")
		if r.Header.Get("Authorization") != "Bearer "+ciToken {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/api/v1/credentials/other-api":
			w.WriteHeader(403)
			w.Write([]byte(`{"message":"no trust policy matches this token's audience and claims"}`))
		case "/api/v1/credentials/ambiguous":
			if ws.policy == "" {
				w.WriteHeader(409)
				return
			}
			fallthrough
		default:
			json.NewEncoder(w).Encode(Value{SpecKey: "deploy-key", Value: keyValue})
		}
	}))
	t.Cleanup(ws.Close)
	return ws
}

// runner stands in for the Actions runner's token endpoint and records the audience asked for.
func runner(t *testing.T, audience *string) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "bearer runner-secret" || r.URL.Query().Get("api-version") != "2.0" {
			w.WriteHeader(403)
			return
		}
		*audience = r.URL.Query().Get("audience")
		json.NewEncoder(w).Encode(map[string]string{"value": ciToken})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func ciHarness(t *testing.T, url string) *harness {
	h := &harness{env: map[string]string{EnvURL: url, EnvConfig: filepath.Join(t.TempDir(), "login.json")},
		parent: []string{"PATH=/bin"}}
	return h
}

func TestGitHubActions(t *testing.T) {
	ws := newWorkloadServer(t)
	var audience string
	rn := runner(t, &audience)
	h := ciHarness(t, ws.URL)
	h.env["GITHUB_ACTIONS"] = "true"
	h.env["ACTIONS_ID_TOKEN_REQUEST_URL"] = rn.URL + "/token?api-version=2.0"
	h.env["ACTIONS_ID_TOKEN_REQUEST_TOKEN"] = "runner-secret"
	h.env["GITHUB_ENV"] = filepath.Join(t.TempDir(), "github_env")

	code := h.run("env", "--oidc", "auto", "--identity", "0f3b", "deploy-key", "--format", "github-env")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr.String())
	}
	if audience != ws.URL+"/w/0f3b" {
		t.Fatalf("audience %q", audience)
	}
	// Every line is masked, on stderr, before anything else happens; nothing is on stdout.
	for _, l := range lines(keyValue) {
		esc := strings.NewReplacer("%", "%25").Replace(l)
		if !strings.Contains(h.stderr.String(), "::add-mask::"+esc+"\n") {
			t.Errorf("line %q not masked:\n%s", l, h.stderr.String())
		}
	}
	if h.stdout.Len() != 0 {
		t.Fatalf("stdout %q", h.stdout.String())
	}
	b, _ := os.ReadFile(h.env["GITHUB_ENV"])
	name, rest, _ := strings.Cut(string(b), "<<")
	delim, body, _ := strings.Cut(rest, "\n")
	if name != "DEPLOY_KEY" || body != keyValue+"\n"+delim+"\n" {
		t.Fatalf("GITHUB_ENV:\n%s", b)
	}
}

func TestGitHubOutput(t *testing.T) {
	h := newHarness(t, fakeServer(t))
	h.env["GITHUB_OUTPUT"] = filepath.Join(t.TempDir(), "github_output")
	if code := h.run("env", "deploy-key", "--format", "github-output", "--mask", "github"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr.String())
	}
	b, _ := os.ReadFile(h.env["GITHUB_OUTPUT"])
	if !strings.HasPrefix(string(b), "DEPLOY_KEY<<CREDVANE_") || !strings.Contains(string(b), "\ngood-key\n") ||
		!strings.Contains(h.stderr.String(), "::add-mask::good-key") {
		t.Fatalf("%q %q", b, h.stderr.String())
	}
}

func TestNoTokenInAnActionsJob(t *testing.T) {
	h := ciHarness(t, "https://credvane.example.com")
	h.env["GITHUB_ACTIONS"] = "true"
	if code := h.run("get", "--oidc", "auto", "--identity", "x", "deploy-key"); code != 1 ||
		!strings.Contains(h.stderr.String(), "id-token: write") {
		t.Fatalf("exit %d: %s", code, h.stderr.String())
	}
}

func TestGitHubNeedsAnAudience(t *testing.T) {
	h := ciHarness(t, "https://credvane.example.com")
	h.env["ACTIONS_ID_TOKEN_REQUEST_URL"] = "https://runner.example/token"
	h.env["ACTIONS_ID_TOKEN_REQUEST_TOKEN"] = "x"
	if code := h.run("get", "--oidc", "github", "deploy-key"); code != 2 || !strings.Contains(h.stderr.String(), "--identity") {
		t.Fatalf("exit %d: %s", code, h.stderr.String())
	}
}

func TestGitLabAndPolicy(t *testing.T) {
	ws := newWorkloadServer(t)
	h := ciHarness(t, ws.URL)
	h.env["GITLAB_CI"] = "true"
	h.env[GitLabTokenVariable] = ciToken
	h.env[EnvOIDC] = "auto"
	if code := h.run("get", "ambiguous"); code != 1 || !strings.Contains(h.stderr.String(), "--policy") {
		t.Fatalf("409: exit %d: %s", code, h.stderr.String())
	}
	if code := h.run("get", "ambiguous", "--policy", "deploy-main"); code != 0 || h.stdout.String() != keyValue {
		t.Fatalf("exit %d: %s", code, h.stderr.String())
	}
	if ws.policy != "deploy-main" {
		t.Fatalf("policy %q", ws.policy)
	}
	// GitLab has no runtime masking, so nothing is printed for it.
	if strings.Contains(h.stderr.String(), "add-mask") {
		t.Fatal("masked on GitLab")
	}
}

func TestForbiddenShowsTheClaims(t *testing.T) {
	ws := newWorkloadServer(t)
	h := ciHarness(t, ws.URL)
	tokenFile := filepath.Join(t.TempDir(), "token")
	os.WriteFile(tokenFile, []byte(ciToken+"\n"), 0o600)
	h.run("get", "--oidc", "file:"+tokenFile, "other-api")
	msg := h.stderr.String()
	for _, want := range []string{`no trust policy lets this token read "other-api"`,
		`iss="https://token.actions.githubusercontent.com"`, `repository="example-org/api"`} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, ciToken) || strings.Contains(msg, "exp=") {
		t.Errorf("message shows the token or its times:\n%s", msg)
	}
}

func TestUntrustedTokenNamesASwitchedOffPolicy(t *testing.T) {
	ws := newWorkloadServer(t)
	h := ciHarness(t, ws.URL)
	other := jwt(map[string]any{"iss": "https://gitlab.example.com", "aud": "x", "sub": "project_path:example-org/api"})
	h.env["CI_TOKEN"] = other
	if code := h.run("get", "--oidc", "env:CI_TOKEN", "deploy-key"); code != 1 {
		t.Fatalf("exit %d: %s", code, h.stderr.String())
	}
	msg := h.stderr.String()
	for _, want := range []string{"did not trust the OIDC token", "switched off", `iss="https://gitlab.example.com"`} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
}

func TestAnAudienceForAnIssuedTokenIsFlagged(t *testing.T) {
	ws := newWorkloadServer(t)
	h := ciHarness(t, ws.URL)
	h.env["CI_TOKEN"] = ciToken
	if code := h.run("get", "--oidc", "env:CI_TOKEN", "--audience", "https://elsewhere.example.com", "deploy-key"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr.String())
	}
	if msg := h.stderr.String(); !strings.Contains(msg, "warning: --audience is not used with --oidc env:CI_TOKEN") {
		t.Errorf("no warning:\n%s", msg)
	}
	if h.stdout.String() != keyValue {
		t.Fatal("the read should still work")
	}
}

func TestAnAudienceForARequestedTokenIsUsedQuietly(t *testing.T) {
	ws := newWorkloadServer(t)
	h := ciHarness(t, ws.URL)
	var asked string
	r := runner(t, &asked)
	h.env["ACTIONS_ID_TOKEN_REQUEST_URL"] = r.URL + "/token?api-version=2.0"
	h.env["ACTIONS_ID_TOKEN_REQUEST_TOKEN"] = "runner-secret"
	h.run("get", "--oidc", "github", "--audience", "https://aud.example.com", "deploy-key")
	if asked != "https://aud.example.com" {
		t.Fatalf("asked for %q", asked)
	}
	if strings.Contains(h.stderr.String(), "is not used") {
		t.Errorf("warned for a token it asked for:\n%s", h.stderr.String())
	}
}

func TestRunWithOIDCKeepsTheRunnerVariables(t *testing.T) {
	ws := newWorkloadServer(t)
	h := ciHarness(t, ws.URL)
	h.env["BUILD"] = "1"
	h.parent = append(h.parent, "CI_TOKEN="+ciToken)
	h.env["CI_TOKEN"] = ciToken
	if code := h.run("run", "--oidc", "env:CI_TOKEN", "--mask", "none", "deploy-key", "--", "deploy"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr.String())
	}
	if v, _ := h.childEnv("DEPLOY_KEY"); v != keyValue {
		t.Fatal("not injected")
	}
}

func TestOIDCAndAnExchangeTokenConflict(t *testing.T) {
	h := ciHarness(t, "https://credvane.example.com")
	if code := h.run("ls", "--oidc", "gitlab", "--token-file", "-"); code != 2 {
		t.Fatalf("exit %d: %s", code, h.stderr.String())
	}
}

func TestEnvOutIsPrivate(t *testing.T) {
	h := newHarness(t, fakeServer(t))
	out := filepath.Join(t.TempDir(), "app.env")
	if code := h.run("env", "deploy-key", "--format", "dotenv", "--out", out); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr.String())
	}
	info, _ := os.Stat(out)
	b, _ := os.ReadFile(out)
	if info.Mode().Perm() != 0o600 || string(b) != "DEPLOY_KEY=\"good-key\"\n" || h.stdout.Len() != 0 {
		t.Fatalf("mode %v content %q stdout %q", info.Mode().Perm(), b, h.stdout.String())
	}
}

func TestInject(t *testing.T) {
	h := newHarness(t, fakeServer(t))
	dir := t.TempDir()
	tmpl := filepath.Join(dir, "config.yaml.tmpl")
	os.WriteFile(tmpl, []byte("deploy: {{ credvane://deploy-key }}\nagain: {{credvane://deploy-key}}\nkeep: {{ other }}\n"), 0o644)
	out := filepath.Join(dir, "config.yaml")
	if code := h.run("inject", "-i", tmpl, "-o", out); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr.String())
	}
	b, _ := os.ReadFile(out)
	info, _ := os.Stat(out)
	if string(b) != "deploy: good-key\nagain: good-key\nkeep: {{ other }}\n" || info.Mode().Perm() != 0o600 {
		t.Fatalf("%q %v", b, info.Mode().Perm())
	}
	// From stdin to stdout, and all or nothing.
	h.stdin = "a={{ credvane://deploy-key }} b={{ credvane://registry-read }}"
	if code := h.run("inject"); code != 1 || h.stdout.Len() != 0 {
		t.Fatalf("exit %d stdout %q", code, h.stdout.String())
	}
	h.stdin = "x={{ credvane://a/b }}"
	if code := h.run("inject"); code != 1 {
		t.Fatalf("bad reference accepted: %d", code)
	}
}

// fakeKeychain is an in-memory OS keychain.
type fakeKeychain map[string]string

func (fakeKeychain) Name() string                       { return "test keychain" }
func (k fakeKeychain) Set(account, secret string) error { k[account] = secret; return nil }
func (k fakeKeychain) Get(account string) (string, error) {
	return k[account], nil
}
func (k fakeKeychain) Delete(account string) error { delete(k, account); return nil }

func TestLoginToTheKeychain(t *testing.T) {
	srv := fakeServer(t)
	h := newHarness(t, srv)
	delete(h.env, EnvToken)
	kc := fakeKeychain{}
	h.keychain = kc
	h.stdin = goodToken
	if code := h.run("login"); code != 0 || !strings.Contains(h.stderr.String(), "test keychain") {
		t.Fatalf("login: %d %s", code, h.stderr.String())
	}
	b, _ := os.ReadFile(h.env[EnvConfig])
	if strings.Contains(string(b), goodToken) || kc[srv.URL] != goodToken {
		t.Fatalf("file %s keychain %v", b, kc)
	}
	h.stdin = ""
	if code := h.run("get", "deploy-key"); code != 0 || h.stdout.String() != "good-key" {
		t.Fatalf("get: %d %s", code, h.stderr.String())
	}
	h.run("logout")
	if len(kc) != 0 {
		t.Fatal("logout left the token in the keychain")
	}
}

func TestSavedTokenIsOnlySentToItsServer(t *testing.T) {
	srv := fakeServer(t)
	h := newHarness(t, srv)
	delete(h.env, EnvToken)
	h.stdin = goodToken
	h.run("login", "--store", "file")
	h.env[EnvURL] = "https://elsewhere.example.com"
	if code := h.run("ls"); code != 1 || !strings.Contains(h.stderr.String(), "no token") {
		t.Fatalf("exit %d: %s", code, h.stderr.String())
	}
}
