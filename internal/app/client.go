package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Spec is one entry of GET /api/v1/credentials: a spec the token may read.
type Spec struct {
	SpecID    string `json:"specId"`
	Key       string `json:"key"`
	Name      string `json:"name"`
	Source    string `json:"source"`
	Available bool   `json:"available"`
}

// Value is GET /api/v1/credentials/{spec}: the current value of a spec.
type Value struct {
	SpecID       string     `json:"specId"`
	SpecKey      string     `json:"specKey"`
	SpecName     string     `json:"specName"`
	Value        string     `json:"value"`
	Verification string     `json:"verification"`
	Expiry       *time.Time `json:"expiry"`
}

// Client speaks Credvane's credentials API (/api/v1/credentials) with an exchange token.
type Client struct {
	base     *url.URL
	token    string
	workload bool   // the token is a workload's OIDC token, not an exchange token
	session  bool   // the token is a person's CLI session from signing in with the browser
	policy   string // ?policy= when several trust policies match
	http     *http.Client
}

// APIError is a non-2xx answer. Its message never contains a credential value: the server's error bodies do not
// carry one, and the CLI adds only the spec key.
type APIError struct {
	Status   int
	Message  string // the server's "message", if any
	Spec     string // the spec asked for, empty for the list
	Workload bool
	Session  bool
	Claims   string // for a workload token: its issuer, audience and claims, which are not secret
}

func (e *APIError) Error() string {
	server := ""
	if e.Message != "" {
		server = " (Credvane said: " + e.Message + ")"
	}
	if e.Workload {
		switch e.Status {
		case http.StatusUnauthorized:
			return "Credvane did not trust the OIDC token: no enabled trust policy names its issuer (the issuer is " +
				"not configured, or its policies are switched off), the token is expired or not yet valid, or its " +
				"signature does not check" + server + "." + e.claims()
		case http.StatusForbidden:
			return "no trust policy lets this token read" + e.what() + server + ". Compare the policy's issuer, " +
				"audience and claims with the token's:" + e.claims()
		case http.StatusConflict:
			return "several trust policies match this token; name one with --policy" + server
		}
	}
	if e.Session {
		switch e.Status {
		case http.StatusUnauthorized:
			return "Credvane did not accept the session: it expired or was ended, or your user is deactivated" +
				server + ". Run `credvane login` to sign in again."
		case http.StatusForbidden:
			return fmt.Sprintf("there is no spec %q%s. `credvane ls` lists the credentials you hold.", e.Spec, server)
		case http.StatusNotFound:
			return fmt.Sprintf("you hold no active credential for %q%s. Add one on the Credentials page; "+
				"`credvane ls` lists the ones you hold.", e.Spec, server)
		}
	}
	switch e.Status {
	case http.StatusUnauthorized:
		return "Credvane did not accept the token: it is unknown, expired or revoked, or its owner is deactivated" +
			server + ". Create a new token on the Tokens page and run `credvane login` again."
	case http.StatusForbidden:
		if e.Spec != "" {
			return fmt.Sprintf("this token may not read %q%s. Its specs are listed by `credvane ls`; "+
				"create a token that includes it on the Tokens page.", e.Spec, server)
		}
		return "this token may not read credentials" + server
	case http.StatusNotFound:
		if e.Workload {
			return fmt.Sprintf("the identity holds no active credential for %q%s", e.Spec, server)
		}
		return fmt.Sprintf("no active credential for %q%s. Add or fix it on the Credentials page; "+
			"`credvane ls` shows which specs have one.", e.Spec, server)
	case http.StatusTooManyRequests:
		return "Credvane is limiting requests; try again shortly" + server
	}
	return fmt.Sprintf("Credvane answered %d%s", e.Status, server)
}

func (e *APIError) what() string {
	if e.Spec == "" {
		return ""
	}
	return fmt.Sprintf(" %q", e.Spec)
}

func (e *APIError) claims() string {
	if e.Claims == "" {
		return ""
	}
	return e.Claims
}

// NewClient checks the address and returns a client. A token is only ever sent over HTTPS, or plain HTTP to this
// machine (a local development server).
func NewClient(rawURL, token string) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(rawURL, "/"))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("%q is not a Credvane address; use https://credvane.example.com", rawURL)
	}
	if u.Scheme == "http" && !isLoopback(u.Hostname()) {
		return nil, fmt.Errorf("refusing to send a token over plain HTTP to %s; use https://", u.Host)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%q: the Credvane address takes no query or fragment", rawURL)
	}
	return &Client{
		base:  u,
		token: token,
		http: &http.Client{
			Timeout: 30 * time.Second,
			// Never follow a redirect: it would carry the bearer token to wherever it points.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func isLoopback(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// List returns the specs the token may read, and whether each has an active credential.
func (c *Client) List() ([]Spec, error) {
	var specs []Spec
	if err := c.get("/api/v1/credentials", "", &specs); err != nil {
		return nil, err
	}
	return specs, nil
}

// Get reads the current value of a spec, by key or id.
func (c *Client) Get(spec string) (*Value, error) {
	var v Value
	if err := c.get("/api/v1/credentials/"+url.PathEscape(spec), spec, &v); err != nil {
		return nil, err
	}
	return &v, nil
}

func (c *Client) get(path, spec string, out any) error {
	target := c.base.String() + path
	if c.policy != "" {
		target += "?policy=" + url.QueryEscape(c.policy)
	}
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "credvane-cli/"+Version())
	resp, err := c.http.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			return fmt.Errorf("could not reach Credvane at %s: %w", c.base, uerr.Err)
		}
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("reading Credvane's answer: %w", err)
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(body, &e)
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			return fmt.Errorf("Credvane answered with a redirect (%d) to %q; check the address (it is not followed)",
				resp.StatusCode, resp.Header.Get("Location"))
		}
		apiErr := &APIError{Status: resp.StatusCode, Message: e.Message, Spec: spec, Workload: c.workload,
			Session: c.session}
		if c.workload {
			apiErr.Claims = describeClaims(c.token)
		}
		return apiErr
	}
	if err := json.Unmarshal(body, out); err != nil {
		// Do not echo the body: for a read it may hold the value.
		return fmt.Errorf("Credvane's answer was not the expected JSON; is %s a Credvane server?", c.base)
	}
	return nil
}
