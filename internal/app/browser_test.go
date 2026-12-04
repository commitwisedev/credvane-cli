package app

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const sessionToken = "css_session"

// sessionServer answers like Credvane for the browser login: it swaps the code csc_ok, with the verifier whose
// challenge the login page was opened with, for a session that reads deploy-key; and it ends the session on DELETE.
type sessionServer struct {
	*httptest.Server
	mu        sync.Mutex
	challenge string
	ended     bool
}

func newSessionServer(t *testing.T) *sessionServer {
	s := &sessionServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		s.mu.Lock()
		defer s.mu.Unlock()
		if r.URL.Path == "/api/v1/cli/session" && r.Method == http.MethodPost {
			var body struct{ Code, Verifier string }
			json.NewDecoder(r.Body).Decode(&body)
			sum := sha256.Sum256([]byte(body.Verifier))
			if body.Code != "csc_ok" || (s.challenge != "" && base64.RawURLEncoding.EncodeToString(sum[:]) != s.challenge) {
				w.WriteHeader(400)
				w.Write([]byte(`{"message":"the login code is unknown, expired or already used"}`))
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"token": sessionToken, "expiry": time.Now().Add(12 * time.Hour),
				"organization": "default", "email": "alice@example.com", "name": "Alice"})
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+sessionToken || s.ended {
			w.WriteHeader(401)
			return
		}
		switch {
		case r.URL.Path == "/api/v1/cli/session" && r.Method == http.MethodDelete:
			s.ended = true
			w.WriteHeader(204)
		case r.URL.Path == "/api/v1/credentials":
			w.Write([]byte(`[{"specId":"1","key":"deploy-key","name":"Deploy key","source":"apikey","available":true}]`))
		case r.URL.Path == "/api/v1/credentials/deploy-key":
			json.NewEncoder(w).Encode(Value{SpecKey: "deploy-key", Value: "alice-key"})
		default:
			w.WriteHeader(404)
			w.Write([]byte(`{"message":"active credential for Other not found"}`))
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func sessionHarness(t *testing.T, srv *sessionServer) *harness {
	h := &harness{env: map[string]string{
		EnvURL:    srv.URL,
		EnvConfig: filepath.Join(t.TempDir(), "login.json"),
		"DISPLAY": ":0",
	}, tty: true}
	return h
}

// approve plays the person's browser: it checks the login page's address, then sends the code back to the CLI.
func (s *sessionServer) approve(t *testing.T, code string, tamper func(q url.Values)) func(string) error {
	return func(page string) error {
		u, err := url.Parse(page)
		if err != nil || !strings.HasSuffix(u.Path, "/cli-login") {
			t.Errorf("opened %q", page)
		}
		q := u.Query()
		s.mu.Lock()
		s.challenge = q.Get("challenge")
		s.mu.Unlock()
		if len(q.Get("challenge")) != 43 || q.Get("state") == "" || q.Get("port") == "" ||
			!strings.HasPrefix(q.Get("client"), "credvane CLI") {
			t.Errorf("login page query %v", q)
		}
		back := url.Values{"code": {code}, "state": {q.Get("state")}}
		if tamper != nil {
			tamper(back)
		}
		go func() {
			resp, err := http.Get("http://127.0.0.1:" + q.Get("port") + "/callback?" + back.Encode())
			if err == nil {
				resp.Body.Close()
			}
		}()
		return nil
	}
}

func TestBrowserLoginSavesASession(t *testing.T) {
	srv := newSessionServer(t)
	h := sessionHarness(t, srv)
	h.browser = srv.approve(t, "csc_ok", nil)
	if code := h.run("login"); code != 0 {
		t.Fatalf("login: %d %s", code, h.stderr.String())
	}
	if !strings.Contains(h.stderr.String(), "as alice@example.com") {
		t.Fatalf("stderr %q", h.stderr.String())
	}
	b, _ := os.ReadFile(h.env[EnvConfig])
	var saved Saved
	if err := json.Unmarshal(b, &saved); err != nil || saved.Kind != kindSession || saved.Expiry == nil ||
		saved.Token != sessionToken {
		t.Fatalf("saved %s", b)
	}
	h.tty = false
	if code := h.run("get", "deploy-key"); code != 0 || h.stdout.String() != "alice-key" {
		t.Fatalf("get: %d %q %q", code, h.stdout.String(), h.stderr.String())
	}
	if code := h.run("get", "other"); code != 1 || !strings.Contains(h.stderr.String(), "you hold no active credential") {
		t.Fatalf("get other: %d %q", code, h.stderr.String())
	}
	if code := h.run("logout"); code != 0 || !strings.Contains(h.stderr.String(), "session is ended") || !srv.ended {
		t.Fatalf("logout: %d %q ended=%v", code, h.stderr.String(), srv.ended)
	}
}

func TestBrowserLoginToTheKeychain(t *testing.T) {
	srv := newSessionServer(t)
	h := sessionHarness(t, srv)
	kc := fakeKeychain{}
	h.keychain = kc
	h.browser = srv.approve(t, "csc_ok", nil)
	if code := h.run("login"); code != 0 {
		t.Fatalf("login: %d %s", code, h.stderr.String())
	}
	b, _ := os.ReadFile(h.env[EnvConfig])
	if strings.Contains(string(b), sessionToken) || kc[srv.URL] != sessionToken {
		t.Fatalf("file %s keychain %v", b, kc)
	}
}

func TestBrowserLoginIgnoresACallbackWithTheWrongState(t *testing.T) {
	srv := newSessionServer(t)
	h := sessionHarness(t, srv)
	old := loginTimeout
	loginTimeout = 2 * time.Second
	t.Cleanup(func() { loginTimeout = old })
	h.browser = srv.approve(t, "csc_ok", func(q url.Values) { q.Set("state", "forged") })
	if code := h.run("login"); code != 1 || !strings.Contains(h.stderr.String(), "not approved") {
		t.Fatalf("login: %d %s", code, h.stderr.String())
	}
	if _, err := os.Stat(h.env[EnvConfig]); !os.IsNotExist(err) {
		t.Fatal("saved without an approved login")
	}
}

func TestBrowserLoginCancelled(t *testing.T) {
	srv := newSessionServer(t)
	h := sessionHarness(t, srv)
	h.browser = srv.approve(t, "", func(q url.Values) { q.Del("code"); q.Set("error", "denied") })
	if code := h.run("login"); code != 1 || !strings.Contains(h.stderr.String(), "cancelled") {
		t.Fatalf("login: %d %s", code, h.stderr.String())
	}
}

func TestLoginWithoutABrowserTakesAPastedCode(t *testing.T) {
	srv := newSessionServer(t)
	h := sessionHarness(t, srv)
	h.browser = func(string) error { t.Error("opened a browser with --no-browser"); return nil }
	h.stdin = "csc_ok"
	if code := h.run("login", "--no-browser"); code != 0 {
		t.Fatalf("login: %d %s", code, h.stderr.String())
	}
	if !strings.Contains(h.stderr.String(), srv.URL+"/cli-login?") {
		t.Fatalf("no sign-in link: %s", h.stderr.String())
	}
	if strings.Contains(h.stderr.String(), "port=") {
		t.Fatalf("a pasted code needs no loopback port: %s", h.stderr.String())
	}
}

func TestOverSSHTheCodeIsPasted(t *testing.T) {
	srv := newSessionServer(t)
	h := sessionHarness(t, srv)
	h.env["SSH_CONNECTION"] = "10.0.0.1 1 10.0.0.2 22"
	h.browser = func(string) error { t.Error("opened a browser over SSH"); return nil }
	h.stdin = "csc_ok"
	if code := h.run("login"); code != 0 || !strings.Contains(h.stderr.String(), "paste the code") {
		t.Fatalf("login: %d %s", code, h.stderr.String())
	}
}

func TestAnExpiredSessionSaysToLogInAgain(t *testing.T) {
	srv := newSessionServer(t)
	h := sessionHarness(t, srv)
	past := time.Now().Add(-time.Minute)
	if _, err := save(h.envOf(), Saved{URL: srv.URL, Store: "file", Token: sessionToken, Kind: kindSession,
		Expiry: &past}); err != nil {
		t.Fatal(err)
	}
	if code := h.run("ls"); code != 1 || !strings.Contains(h.stderr.String(), "credvane login") {
		t.Fatalf("ls: %d %s", code, h.stderr.String())
	}
}

func TestWithTokenKeepsTheExchangeTokenPrompt(t *testing.T) {
	srv := fakeServer(t)
	h := newHarness(t, srv)
	delete(h.env, EnvToken)
	h.tty = true
	h.env["DISPLAY"] = ":0"
	h.browser = func(string) error { t.Error("opened a browser with --with-token"); return nil }
	h.stdin = goodToken
	if code := h.run("login", "--with-token"); code != 0 || !strings.Contains(h.stderr.String(), "Exchange token") {
		t.Fatalf("login: %d %s", code, h.stderr.String())
	}
}

func (h *harness) envOf() func(string) string { return func(k string) string { return h.env[k] } }

func TestLogoutWithNothingSaved(t *testing.T) {
	h := newHarness(t, fakeServer(t))
	if code := h.run("logout"); code != 0 || !strings.Contains(h.stderr.String(), "Not logged in") ||
		strings.Contains(h.stderr.String(), "still works") {
		t.Fatalf("logout: %d %q", code, h.stderr.String())
	}
}
