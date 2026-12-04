package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The environment variables the CLI reads. Each flag of the same name wins over its variable.
const (
	EnvURL      = "CREDVANE_URL"
	EnvToken    = "CREDVANE_TOKEN"
	EnvConfig   = "CREDVANE_CONFIG" // where `login` keeps the address and token; for tests and unusual setups
	EnvOIDC     = "CREDVANE_OIDC"
	EnvIdentity = "CREDVANE_IDENTITY"
	EnvAudience = "CREDVANE_AUDIENCE"
	EnvPolicy   = "CREDVANE_POLICY"
	EnvMask     = "CREDVANE_MASK"
)

const tokenPrefix = "cst_"

// kindSession marks a saved login that is a CLI session from signing in with the browser, not an exchange token.
const kindSession = "session"

// Saved is what `credvane login` keeps: the address, and the exchange token or session token or where it is (the OS
// keychain). A session also keeps its expiry and who it is for, which are not secret.
type Saved struct {
	URL          string     `json:"url"`
	Store        string     `json:"store"`           // "file" or "keychain"
	Token        string     `json:"token,omitempty"` // only when Store is "file"
	Kind         string     `json:"kind,omitempty"`  // "session", or empty for an exchange token
	Expiry       *time.Time `json:"expiry,omitempty"`
	Email        string     `json:"email,omitempty"`
	Organization string     `json:"organization,omitempty"`
}

func configPath(env func(string) string) (string, error) {
	if p := env(EnvConfig); p != "" {
		return p, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("no configuration directory (%v); set %s", err, EnvConfig)
	}
	return filepath.Join(dir, "credvane", "login.json"), nil
}

func loadSaved(env func(string) string) (*Saved, error) {
	p, err := configPath(env)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s Saved
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("%s is not valid; run `credvane logout` and log in again", p)
	}
	if s.Store == "" {
		s.Store = "file"
	}
	return &s, nil
}

func save(env func(string) string, s Saved) (string, error) {
	p, err := configPath(env)
	if err != nil {
		return "", err
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	return p, writePrivate(p, append(b, '\n'))
}

// writePrivate writes a file only its owner can read: through a temporary file created 0600 and renamed, so the
// content is never readable by others, even briefly.
func writePrivate(path string, content []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".credvane-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// conn says how to reach Credvane and prove who is calling: a workload's OIDC token (--oidc), or an exchange token
// from a flag, the environment or `credvane login` (which may instead have saved a session from the browser), in
// that order.
type conn struct {
	urlFromFlag  string
	tokenFile    string
	tokenLiteral string
	oidc         string
	identity     string
	audience     string
	policy       string
	sys          IO
}

func (c *conn) register(fs interface {
	StringVar(*string, string, string, string)
}) {
	fs.StringVar(&c.urlFromFlag, "url", "", "Credvane's address")
	fs.StringVar(&c.tokenFile, "token-file", "", "read the exchange token from a file, or stdin with -")
	fs.StringVar(&c.tokenLiteral, "token", "", "the exchange token itself (avoid: it shows in the process list)")
	fs.StringVar(&c.oidc, "oidc", "", "use the workload's OIDC token: auto, github, buildkite, gitlab, env:VAR or file:PATH")
	fs.StringVar(&c.identity, "identity", "", "with --oidc: the identity's id; the audience is <url>/w/<id>")
	fs.StringVar(&c.audience, "audience", "", "with --oidc: the audience to ask for, when the policy's is not <url>/w/<id>")
	fs.StringVar(&c.policy, "policy", "", "with --oidc: the trust policy to use when several match")
}

func readToken(r io.Reader) (string, error) {
	b, err := io.ReadAll(io.LimitReader(r, 64<<10))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func (c *conn) env(name string) string { return c.sys.Env(name) }

// address is the Credvane URL from the flag, the environment or the saved login.
func (c *conn) address(saved *Saved) string {
	u := firstNonEmpty(c.urlFromFlag, c.env(EnvURL))
	if u == "" && saved != nil {
		u = saved.URL
	}
	return u
}

func (c *conn) resolve() (*Client, error) {
	saved, err := loadSaved(c.env)
	if err != nil {
		return nil, err
	}
	u := c.address(saved)
	if u == "" {
		return nil, errors.New("no Credvane address: set " + EnvURL + ", pass --url, or run `credvane login`")
	}
	if mode := firstNonEmpty(c.oidc, c.env(EnvOIDC)); mode != "" {
		return c.workload(u, mode)
	}
	token := ""
	switch {
	case c.tokenLiteral != "":
		fmt.Fprintln(c.sys.Stderr, "warning: a token on the command line can be read from the process list and "+
			"shell history; prefer "+EnvToken+", --token-file or `credvane login`")
		token = c.tokenLiteral
	case c.tokenFile != "":
		if token, err = c.readTokenFile(c.tokenFile); err != nil {
			return nil, err
		}
	case c.env(EnvToken) != "":
		token = strings.TrimSpace(c.env(EnvToken))
	case saved != nil && strings.TrimRight(saved.URL, "/") == strings.TrimRight(u, "/"):
		if saved.Kind == kindSession && saved.Expiry != nil && !saved.Expiry.After(time.Now()) {
			return nil, fmt.Errorf("your session ended at %s; run `credvane login` to sign in again",
				saved.Expiry.Local().Format("2006-01-02 15:04 MST"))
		}
		if token, err = savedToken(saved, c.sys); err != nil {
			return nil, err
		}
	}
	if strings.HasPrefix(token, sessionPrefix) {
		client, err := NewClient(u, token)
		if err != nil {
			return nil, err
		}
		client.session = true
		return client, nil
	}
	if token == "" {
		return nil, errors.New("no token: set " + EnvToken + ", pass --token-file, or run `credvane login`. " +
			"Create one on the Tokens page in Credvane")
	}
	if !strings.HasPrefix(token, tokenPrefix) {
		if looksLikeJWT(token) {
			return nil, errors.New("that is an OIDC token, not an exchange token; pass it with --oidc env:VAR or " +
				"--oidc file:PATH")
		}
		return nil, errors.New("that is not an exchange token (they start with " + tokenPrefix + ")")
	}
	return NewClient(u, token)
}

func (c *conn) readTokenFile(path string) (string, error) {
	var r io.Reader = c.sys.Stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return "", fmt.Errorf("reading the token: %w", err)
		}
		defer f.Close()
		r = f
	}
	t, err := readToken(r)
	if err != nil {
		return "", fmt.Errorf("reading the token: %w", err)
	}
	return t, nil
}

func savedToken(s *Saved, sys IO) (string, error) {
	if s.Store != "keychain" {
		return s.Token, nil
	}
	if sys.Keychain == nil {
		return "", errors.New("the token was saved in the OS keychain, which is not available here; " +
			"run `credvane login` again")
	}
	t, err := sys.Keychain.Get(s.URL)
	if err != nil {
		return "", fmt.Errorf("reading the token from the %s: %w", sys.Keychain.Name(), err)
	}
	return t, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
