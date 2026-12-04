package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	goodToken = "cst_good"
	// A multi-line value with quotes and shell metacharacters, like a private key with a passphrase comment.
	keyValue = "-----BEGIN KEY-----\nab'c\"$HOME`x`\n-----END KEY-----"
)

// fakeServer answers like Credvane's /api/v1/credentials for a token that may read deploy-key (active),
// npm-token (active) and registry-read (no credential), and not other-api.
func fakeServer(t *testing.T) *httptest.Server {
	t.Helper()
	values := map[string]string{"deploy-key": "good-key", "npm-token": keyValue}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer "+goodToken {
			w.WriteHeader(401)
			w.Write([]byte(`{"message":"Unauthorized"}`))
			return
		}
		switch r.URL.Path {
		case "/api/v1/credentials":
			w.Write([]byte(`[
			  {"specId":"1","key":"deploy-key","name":"Deploy key","source":"apikey","available":true},
			  {"specId":"2","key":"npm-token","name":"npm token","source":"apikey","available":true},
			  {"specId":"3","key":"registry-read","name":"Registry","source":"apikey","available":false}]`))
		case "/api/v1/credentials/other-api":
			w.WriteHeader(403)
			w.Write([]byte(`{"message":"this token may not read that credential spec"}`))
		case "/api/v1/credentials/registry-read":
			w.WriteHeader(404)
			w.Write([]byte(`{"message":"active credential for Registry not found"}`))
		default:
			key := strings.TrimPrefix(r.URL.Path, "/api/v1/credentials/")
			v, ok := values[key]
			if !ok {
				// An unknown key answers like a spec the token does not cover, so keys cannot be probed.
				w.WriteHeader(403)
				w.Write([]byte(`{"message":"this token may not read that credential spec"}`))
				return
			}
			json.NewEncoder(w).Encode(Value{SpecKey: key, Value: v, Verification: "ATTESTED"})
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

type harness struct {
	env            map[string]string
	stdin          string
	stdout, stderr bytes.Buffer
	tty            bool
	execArgv       []string
	execEnv        []string
	parent         []string
	keychain       Keychain
	browser        func(url string) error
}

func newHarness(t *testing.T, srv *httptest.Server) *harness {
	return &harness{env: map[string]string{
		EnvURL:    srv.URL,
		EnvToken:  goodToken,
		EnvConfig: filepath.Join(t.TempDir(), "login.json"),
	}, parent: []string{"PATH=/bin", "HOME=/home/x", EnvToken + "=" + goodToken}}
}

func (h *harness) run(args ...string) int {
	h.stdout.Reset()
	h.stderr.Reset()
	return Main(args, IO{
		Stdin:      strings.NewReader(h.stdin),
		Stdout:     &h.stdout,
		Stderr:     &h.stderr,
		Env:        func(k string) string { return h.env[k] },
		Environ:    func() []string { return h.parent },
		IsTerminal: func(any) bool { return h.tty },
		ReadSecret: func() (string, error) { return h.stdin, nil },
		Exec: func(argv, env []string) error {
			h.execArgv, h.execEnv = argv, env
			return nil
		},
		Keychain: h.keychain,
		OpenBrowser: func(url string) error {
			if h.browser == nil {
				return errors.New("no browser in tests")
			}
			return h.browser(url)
		},
	})
}

func (h *harness) childEnv(name string) (string, bool) {
	for _, kv := range h.execEnv {
		if k, v, _ := strings.Cut(kv, "="); k == name {
			return v, true
		}
	}
	return "", false
}

func TestGetPrintsTheValueAlone(t *testing.T) {
	h := newHarness(t, fakeServer(t))
	if code := h.run("get", "deploy-key"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr.String())
	}
	if h.stdout.String() != "good-key" {
		t.Fatalf("stdout %q", h.stdout.String())
	}
	if h.stderr.Len() != 0 {
		t.Fatalf("unexpected stderr %q", h.stderr.String())
	}
}

func TestGetWarnsOnATerminal(t *testing.T) {
	h := newHarness(t, fakeServer(t))
	h.tty = true
	h.run("get", "deploy-key")
	if !strings.Contains(h.stderr.String(), "warning") || h.stdout.String() != "good-key\n" {
		t.Fatalf("stdout %q stderr %q", h.stdout.String(), h.stderr.String())
	}
}

func TestErrorsSayWhatToDo(t *testing.T) {
	srv := fakeServer(t)
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"get", "other-api"}, `may not read "other-api"`},
		{[]string{"get", "registry-read"}, `no active credential for "registry-read"`},
		{[]string{"get", "nope"}, `may not read "nope"`},
	}
	for _, c := range cases {
		h := newHarness(t, srv)
		if code := h.run(c.args...); code != 1 {
			t.Errorf("%v: exit %d", c.args, code)
		}
		if !strings.Contains(h.stderr.String(), c.want) {
			t.Errorf("%v: stderr %q, want %q", c.args, h.stderr.String(), c.want)
		}
	}
	h := newHarness(t, srv)
	h.env[EnvToken] = "cst_revoked"
	h.run("ls")
	if !strings.Contains(h.stderr.String(), "did not accept the token") {
		t.Errorf("401: %q", h.stderr.String())
	}
}

func TestNotAnExchangeToken(t *testing.T) {
	h := newHarness(t, fakeServer(t))
	h.env[EnvToken] = "eyJhbGciOi.jwt.here"
	if code := h.run("ls"); code != 1 || !strings.Contains(h.stderr.String(), "--oidc env:VAR") {
		t.Fatalf("exit %d: %q", code, h.stderr.String())
	}
}

func TestPlainHTTPOnlyToThisMachine(t *testing.T) {
	h := newHarness(t, fakeServer(t))
	h.env[EnvURL] = "http://credvane.example.com"
	if code := h.run("ls"); code != 1 || !strings.Contains(h.stderr.String(), "plain HTTP") {
		t.Fatalf("exit %d: %q", code, h.stderr.String())
	}
}

func TestTokenOnTheCommandLineWarns(t *testing.T) {
	h := newHarness(t, fakeServer(t))
	delete(h.env, EnvToken)
	h.run("ls", "--token", goodToken)
	if !strings.Contains(h.stderr.String(), "process list") {
		t.Fatalf("stderr %q", h.stderr.String())
	}
}

func TestTokenFromStdin(t *testing.T) {
	h := newHarness(t, fakeServer(t))
	delete(h.env, EnvToken)
	h.stdin = goodToken + "\n"
	if code := h.run("get", "--token-file", "-", "deploy-key"); code != 0 || h.stdout.String() != "good-key" {
		t.Fatalf("exit %d: %q %q", code, h.stdout.String(), h.stderr.String())
	}
}

func TestList(t *testing.T) {
	h := newHarness(t, fakeServer(t))
	h.run("ls")
	out := h.stdout.String()
	for _, want := range []string{"KEY", "deploy-key", "registry-read", "no"} {
		if !strings.Contains(out, want) {
			t.Errorf("ls output lacks %q:\n%s", want, out)
		}
	}
}

func TestLoginSavesAFileOnlyTheOwnerCanRead(t *testing.T) {
	srv := fakeServer(t)
	h := newHarness(t, srv)
	delete(h.env, EnvToken)
	delete(h.env, EnvURL)
	h.stdin = goodToken + "\n"
	if code := h.run("login", "--url", srv.URL+"/"); code != 0 {
		t.Fatalf("login: %d %s", code, h.stderr.String())
	}
	info, err := os.Stat(h.env[EnvConfig])
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode().Perm())
	}
	// With nothing in the environment, the saved login is used.
	h.stdin = ""
	if code := h.run("get", "deploy-key"); code != 0 || h.stdout.String() != "good-key" {
		t.Fatalf("after login: %d %q %q", code, h.stdout.String(), h.stderr.String())
	}
	h.run("logout")
	if _, err := os.Stat(h.env[EnvConfig]); !os.IsNotExist(err) {
		t.Fatalf("logout left %v", err)
	}
}

func TestLoginRefusesATokenCredvaneRejects(t *testing.T) {
	h := newHarness(t, fakeServer(t))
	delete(h.env, EnvToken)
	h.stdin = "cst_wrong"
	if code := h.run("login"); code != 1 || !strings.Contains(h.stderr.String(), "not saved") {
		t.Fatalf("exit %d %q", code, h.stderr.String())
	}
	if _, err := os.Stat(h.env[EnvConfig]); !os.IsNotExist(err) {
		t.Fatal("a rejected token was saved")
	}
}

func TestEnvFormats(t *testing.T) {
	h := newHarness(t, fakeServer(t))
	h.run("env", "deploy-key", "npm-token=NPM")
	want := "export DEPLOY_KEY='good-key'\nexport NPM='-----BEGIN KEY-----\nab'\\''c\"$HOME`x`\n-----END KEY-----'\n"
	if h.stdout.String() != want {
		t.Fatalf("shell:\n%s", h.stdout.String())
	}
	h.run("env", "npm-token", "--format", "json")
	var m map[string]string
	if err := json.Unmarshal(h.stdout.Bytes(), &m); err != nil || m["NPM_TOKEN"] != keyValue {
		t.Fatalf("json: %v %q", err, h.stdout.String())
	}
	h.run("env", "npm-token", "--format", "dotenv")
	entries, err := ParseDotenv(&h.stdout, "out")
	if err != nil || entries[0].Plain != keyValue {
		t.Fatalf("dotenv round trip: %v %+v", err, entries)
	}
}

func TestRunInjectsAndReplacesTheProcess(t *testing.T) {
	h := newHarness(t, fakeServer(t))
	if code := h.run("run", "deploy-key", "-c", "npm-token=NPM", "--", "./deploy.sh", "--flag", "--", "x"); code != 0 {
		t.Fatalf("exit %d %s", code, h.stderr.String())
	}
	if strings.Join(h.execArgv, " ") != "./deploy.sh --flag -- x" {
		t.Fatalf("argv %q", h.execArgv)
	}
	if v, _ := h.childEnv("DEPLOY_KEY"); v != "good-key" {
		t.Fatalf("DEPLOY_KEY %q", v)
	}
	if v, _ := h.childEnv("NPM"); v != keyValue {
		t.Fatalf("NPM %q", v)
	}
	if _, ok := h.childEnv(EnvToken); ok {
		t.Fatal("the exchange token was passed to the program")
	}
	if v, _ := h.childEnv("HOME"); v != "/home/x" {
		t.Fatal("the parent environment was not kept")
	}
	if h.stdout.Len() != 0 || strings.Contains(h.stderr.String(), "good-key") {
		t.Fatalf("run printed something: %q %q", h.stdout.String(), h.stderr.String())
	}
}

func TestRunFailsBeforeStartingWhenAnyReadFails(t *testing.T) {
	h := newHarness(t, fakeServer(t))
	if code := h.run("run", "deploy-key", "registry-read", "--", "true"); code != 1 {
		t.Fatalf("exit %d", code)
	}
	if h.execArgv != nil {
		t.Fatal("the command started")
	}
}

func TestRunRefusesToShadowTheEnvironment(t *testing.T) {
	h := newHarness(t, fakeServer(t))
	h.parent = append(h.parent, "DEPLOY_KEY=from-parent")
	if code := h.run("run", "deploy-key", "--", "true"); code != 1 || !strings.Contains(h.stderr.String(), "--override") {
		t.Fatalf("exit %d %q", code, h.stderr.String())
	}
	if code := h.run("run", "--override", "deploy-key", "--", "true"); code != 0 {
		t.Fatalf("override: %d %s", code, h.stderr.String())
	}
	if v, _ := h.childEnv("DEPLOY_KEY"); v != "good-key" {
		t.Fatalf("DEPLOY_KEY %q", v)
	}
}

func TestRunWithAConfigFile(t *testing.T) {
	h := newHarness(t, fakeServer(t))
	h.parent = append(h.parent, "LOG_LEVEL=debug")
	cfg := filepath.Join(t.TempDir(), "app.env")
	os.WriteFile(cfg, []byte(`# app settings
DEPLOY_KEY=credvane://deploy-key
export NPM_TOKEN="credvane://npm-token"
LOG_LEVEL=info   # the parent's value wins
PORT=8080
`), 0o644)
	if code := h.run("run", "--config", cfg, "-c", "deploy-key=DEPLOY_KEY", "--", "serve"); code != 0 {
		t.Fatalf("exit %d %s", code, h.stderr.String())
	}
	for name, want := range map[string]string{"DEPLOY_KEY": "good-key", "NPM_TOKEN": keyValue, "LOG_LEVEL": "debug",
		"PORT": "8080"} {
		if v, _ := h.childEnv(name); v != want {
			t.Errorf("%s = %q, want %q", name, v, want)
		}
	}
}

func TestRunAll(t *testing.T) {
	h := newHarness(t, fakeServer(t))
	if code := h.run("run", "--all", "--", "env"); code != 0 {
		t.Fatalf("exit %d %s", code, h.stderr.String())
	}
	if _, ok := h.childEnv("DEPLOY_KEY"); !ok {
		t.Error("DEPLOY_KEY missing")
	}
	if _, ok := h.childEnv("NPM_TOKEN"); !ok {
		t.Error("NPM_TOKEN missing")
	}
	if _, ok := h.childEnv("REGISTRY_READ"); ok {
		t.Error("a spec with no credential was set")
	}
	if !strings.Contains(h.stderr.String(), "skipping registry-read") {
		t.Errorf("stderr %q", h.stderr.String())
	}
}

func TestUsageErrors(t *testing.T) {
	h := newHarness(t, fakeServer(t))
	for _, args := range [][]string{
		{"run", "deploy-key"},        // no command
		{"run", "--", "true"},        // nothing to read
		{"get"},                      // no spec
		{"run", "a=1BAD", "--", "x"}, // bad name
		{"env", "--format", "yaml", "a"},
		{"frobnicate"},
	} {
		if code := h.run(args...); code != 2 {
			t.Errorf("%v: exit %d (%s)", args, code, h.stderr.String())
		}
	}
}
