package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// sessionPrefix starts a CLI session token, which `credvane login` gets by signing in with the browser.
const sessionPrefix = "css_"

// loginTimeout is how long `credvane login` waits for the browser.
var loginTimeout = 5 * time.Minute

// session is what Credvane answers when the CLI swaps an approved login code for a session token.
type session struct {
	Token            string    `json:"token"`
	Expiry           time.Time `json:"expiry"`
	Organization     string    `json:"organization"`
	OrganizationName string    `json:"organizationName"`
	Email            string    `json:"email"`
	Name             string    `json:"name"`
}

// browserLogin signs the CLI in as the person signed in to Credvane's web app. The CLI makes a PKCE verifier and
// opens the web app's CLI login page with its challenge; the person approves; the page hands a one-time code back,
// either to a listener on this machine's loopback address or, with pasteCode, shown for the person to paste here. The
// CLI swaps the code and its verifier for a session token, so a code seen by anyone else is of no use to them.
func browserLogin(base *url.URL, pasteCode bool, sys IO) (*session, error) {
	verifier := randomString(32)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	state := randomString(16)

	page := *base
	page.Path = strings.TrimRight(base.Path, "/") + "/cli-login"
	q := url.Values{}
	q.Set("challenge", challenge)
	q.Set("client", clientName())

	var code string
	if pasteCode {
		page.RawQuery = q.Encode()
		fmt.Fprintf(sys.Stderr, "Open this address in a browser where you can sign in to Credvane:\n\n  %s\n\n"+
			"Approve the login, then paste the code it shows.\nCode: ", page.String())
		c, err := sys.ReadSecret()
		fmt.Fprintln(sys.Stderr)
		if err != nil {
			return nil, err
		}
		if code = strings.TrimSpace(c); code == "" {
			return nil, errors.New("no code; run credvane login again")
		}
	} else {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, fmt.Errorf("could not listen on this machine for the browser (%v); use --no-browser", err)
		}
		defer ln.Close()
		q.Set("port", strconv.Itoa(ln.Addr().(*net.TCPAddr).Port))
		q.Set("state", state)
		page.RawQuery = q.Encode()
		got := make(chan callback, 1)
		srv := &http.Server{Handler: callbackHandler(state, got), ReadHeaderTimeout: 10 * time.Second}
		go srv.Serve(ln)
		defer srv.Shutdown(context.Background())

		fmt.Fprintf(sys.Stderr, "Opening Credvane in your browser to sign in. If it does not open, visit:\n\n  %s\n\n",
			page.String())
		if err := sys.OpenBrowser(page.String()); err != nil {
			fmt.Fprintf(sys.Stderr, "(could not open a browser: %v)\n", err)
		}
		fmt.Fprintln(sys.Stderr, "Waiting for you to approve the login…")
		select {
		case cb := <-got:
			if cb.err != nil {
				return nil, cb.err
			}
			code = cb.code
		case <-time.After(loginTimeout):
			return nil, fmt.Errorf("the login was not approved within %s; run credvane login again (or "+
				"credvane login --no-browser to paste a code)", loginTimeout)
		}
	}
	return exchangeCode(base, code, verifier)
}

type callback struct {
	code string
	err  error
}

// callbackHandler takes the code the web app sends back to the loopback address, once, and only with the state this
// login made, so another page cannot feed the CLI a code of its own.
func callbackHandler(state string, got chan<- callback) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/callback" {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			writePage(w, "This sign-in link is not for the credvane login waiting here. Run credvane login again.")
			return
		}
		var cb callback
		switch {
		case q.Get("error") != "":
			cb.err = errors.New("the login was cancelled in the browser")
			writePage(w, "Login cancelled. You can close this tab.")
		case q.Get("code") == "":
			w.WriteHeader(http.StatusBadRequest)
			writePage(w, "No code came back. Run credvane login again.")
			return
		default:
			cb.code = q.Get("code")
			writePage(w, "The credvane CLI is signed in. You can close this tab and return to the terminal.")
		}
		select {
		case got <- cb:
		default: // already answered
		}
	})
}

func writePage(w http.ResponseWriter, message string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprintf(w, "<!doctype html><meta charset=utf-8><title>Credvane</title>"+
		"<body style=\"font-family:system-ui,sans-serif;max-width:32rem;margin:4rem auto\"><p>%s</p></body>",
		html.EscapeString(message))
}

// exchangeCode swaps an approved login code and the PKCE verifier for a session token.
func exchangeCode(base *url.URL, code, verifier string) (*session, error) {
	body, _ := json.Marshal(map[string]string{"code": code, "verifier": verifier})
	req, err := http.NewRequest(http.MethodPost, base.String()+"/api/v1/cli/session", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "credvane-cli/"+Version())
	resp, err := noRedirects().Do(req)
	if err != nil {
		return nil, fmt.Errorf("could not reach Credvane at %s: %v", base, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(raw, &e)
		if e.Message == "" {
			e.Message = fmt.Sprintf("Credvane answered %d", resp.StatusCode)
		}
		return nil, errors.New(e.Message)
	}
	var s session
	if err := json.Unmarshal(raw, &s); err != nil || !strings.HasPrefix(s.Token, sessionPrefix) {
		return nil, fmt.Errorf("Credvane's answer was not a session; is %s a Credvane server?", base)
	}
	return &s, nil
}

// endSession ends a CLI session on the server (credvane logout). Best effort: the caller reports a failure.
func endSession(base, token string) error {
	req, err := http.NewRequest(http.MethodDelete, strings.TrimRight(base, "/")+"/api/v1/cli/session", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", "credvane-cli/"+Version())
	resp, err := noRedirects().Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	// 401: already ended or expired, which is what logout wants.
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusUnauthorized {
		return fmt.Errorf("Credvane answered %d", resp.StatusCode)
	}
	return nil
}

func noRedirects() *http.Client {
	return &http.Client{Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// headless reports whether a browser opened here could not reach this machine's loopback address, or there is no
// browser to open: an SSH session, or a Unix machine without a display.
func headless(env func(string) string) bool {
	if env("SSH_CONNECTION") != "" || env("SSH_TTY") != "" {
		return true
	}
	switch runtime.GOOS {
	case "darwin", "windows":
		return false
	}
	return env("DISPLAY") == "" && env("WAYLAND_DISPLAY") == ""
}

// clientName says which machine the session is for, shown on the approval page and the Tokens page.
func clientName() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		return "credvane CLI"
	}
	return "credvane CLI on " + host
}

func randomString(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand does not fail on supported platforms
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
