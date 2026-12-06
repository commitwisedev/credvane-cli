// Package app is the credvane command line: read credentials from Credvane, with a session from signing in with the
// browser, an exchange token or a workload's OIDC token, and hand them to programs.
package app

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"sort"
	"strings"
	"text/tabwriter"
)

var version = "" // set with -ldflags "-X credvane.dev/cli/internal/app.version=…"

// Version is the release, or the module version for `go install`, or "dev".
func Version() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "dev"
}

// IO is everything a command touches outside itself, so tests can supply their own.
type IO struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	Env            func(string) string
	Environ        func() []string
	// IsTerminal reports whether a stream is a terminal (for warnings and prompts).
	IsTerminal func(any) bool
	// ReadSecret reads a line from the terminal without echoing it.
	ReadSecret func() (string, error)
	// Exec replaces the process with the command (or, where that is not possible, runs it and exits with its code).
	Exec func(argv []string, env []string) error
	// Keychain is the OS credential store, or nil where there is none.
	Keychain Keychain
	// OpenBrowser opens a URL in the person's browser (credvane login).
	OpenBrowser func(url string) error
}

const usage = `credvane reads credentials from Credvane and hands them to programs.

Usage:
  credvane login [--url URL] [--no-browser] [--store auto|keychain|file]
                                         sign in with the browser and save a session that reads your own
                                         credentials; --no-browser shows a link and asks for the code
  credvane login --with-token [--url URL] [--store ...]
                                         save an exchange token instead (read from stdin or a prompt);
                                         also when stdin is not a terminal or $CREDVANE_TOKEN is set
  credvane logout                       end the session or forget the saved token
  credvane ls [--json]                  list the specs the token may read
  credvane get SPEC [--json]            print one credential's value
  credvane env [MAPPING...] [--config FILE] [--all] [--format FORMAT] [--out FILE]
                                         print the values, or write them to a file; FORMAT is shell,
                                         dotenv, json, github-env ($GITHUB_ENV) or github-output
  credvane run [MAPPING...] [--config FILE] [--all] [--override] -- COMMAND [ARGS...]
                                         run COMMAND with the values as environment variables
  credvane inject [-i TEMPLATE] [-o FILE]
                                         fill {{ credvane://spec-key }} references in a template
  credvane version

MAPPING is spec-key (variable DEPLOY_KEY for deploy-key) or spec-key=NAME; -c/--credential takes the same.
A --config file is dotenv; values of the form credvane://spec-key are read from Credvane.

With an exchange token (people, scripts, agents):
  --url URL            Credvane's address (default $CREDVANE_URL, then the saved login)
  --token-file FILE    read the exchange token from FILE, or from stdin with -
  $CREDVANE_TOKEN     the exchange token (cst_...), used when --token-file is not given

With the workload's own OIDC token (CI jobs, pods):
  --oidc MODE          auto, github (also Gitea and Forgejo Actions), buildkite, gitlab, env:VAR or file:PATH
  --identity ID        the identity's id; the audience asked for is <url>/w/<ID>
  --audience AUD       the audience, when the trust policy's is not <url>/w/<ID>
  --policy NAME        the trust policy, when several match
  Each also reads $CREDVANE_OIDC, $CREDVANE_IDENTITY, $CREDVANE_AUDIENCE, $CREDVANE_POLICY.
  --identity and --audience apply to github and buildkite, which ask for a token. A gitlab, env: or file: token is
  already issued with its own audience; the CLI warns if one is given.

  --mask auto|github|buildkite|none
                       register values with the CI log masking before using them (default auto: on in GitHub,
                       Gitea and Forgejo Actions and Buildkite)

See docs/guide/tasks/cli.md.
`

// Main runs the command line and returns the exit code.
func Main(args []string, sys IO) int {
	if len(args) == 0 {
		fmt.Fprint(sys.Stderr, usage)
		return 2
	}
	cmd, rest := args[0], args[1:]
	var err error
	switch cmd {
	case "login":
		err = login(rest, sys)
	case "logout":
		err = logout(rest, sys)
	case "ls", "list":
		err = list(rest, sys)
	case "get":
		err = get(rest, sys)
	case "env":
		err = env(rest, sys)
	case "run", "exec":
		err = run(rest, sys)
	case "inject":
		err = inject(rest, sys)
	case "version", "--version":
		fmt.Fprintln(sys.Stdout, "credvane", Version())
	case "help", "-h", "--help":
		fmt.Fprint(sys.Stdout, usage)
	default:
		fmt.Fprintf(sys.Stderr, "credvane: unknown command %q\n\n%s", cmd, usage)
		return 2
	}
	if err == nil {
		return 0
	}
	var exit exitError
	if errors.As(err, &exit) {
		return exit.code
	}
	fmt.Fprintln(sys.Stderr, "credvane:", err)
	var u usageError
	if errors.As(err, &u) {
		return 2
	}
	return 1
}

type usageError struct{ error }

func (u usageError) Unwrap() error { return u.error }

type exitError struct{ code int }

func (e exitError) Error() string { return fmt.Sprintf("exit %d", e.code) }

func usagef(format string, a ...any) error { return usageError{fmt.Errorf(format, a...)} }

// multi is a repeatable string flag.
type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

// command is a flag set with the connection flags, and --mask for the commands that hand out values.
type command struct {
	fs   *flag.FlagSet
	conn *conn
	mask string
	sys  IO
}

func newCommand(name string, sys IO, handsOutValues bool) *command {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(sys.Stderr)
	c := &command{fs: fs, conn: &conn{sys: sys}, sys: sys}
	c.conn.register(fs)
	if handsOutValues {
		fs.StringVar(&c.mask, "mask", "", "auto, github, buildkite or none")
	}
	return c
}

func (c *command) masker() (*masker, error) {
	return newMasker(firstNonEmpty(c.mask, c.sys.Env(EnvMask)), c.sys)
}

// parse allows flags and positional arguments in any order, like most CLIs (the standard flag package stops at the
// first positional argument).
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, exitError{0}
			}
			return nil, usageError{err}
		}
		args = fs.Args()
		if len(args) == 0 {
			return positional, nil
		}
		positional = append(positional, args[0])
		args = args[1:]
	}
}

func login(args []string, sys IO) error {
	c := newCommand("login", sys, false)
	store := c.fs.String("store", "auto", "where to keep the token: auto (the OS keychain if there is one), keychain or file")
	withToken := c.fs.Bool("with-token", false, "save an exchange token (from stdin or a prompt) instead of signing in with the browser")
	noBrowser := c.fs.Bool("no-browser", false, "do not open a browser: show the link, and paste the code it gives")
	pos, err := parse(c.fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usagef("login takes no arguments; the token is read from stdin, a prompt, or --token-file")
	}
	if c.conn.oidc != "" {
		return usagef("login saves an exchange token; a workload passes --oidc on each command instead")
	}
	switch *store {
	case "auto":
		*store = "file"
		if sys.Keychain != nil {
			*store = "keychain"
		}
	case "keychain":
		if sys.Keychain == nil {
			return errors.New("there is no OS keychain here (on Linux it needs secret-tool and a desktop session); " +
				"use --store file")
		}
	case "file":
	default:
		return usagef("--store is auto, keychain or file")
	}
	saved, err := loadSaved(sys.Env)
	if err != nil {
		return err
	}
	u := c.conn.address(saved)
	if u == "" {
		return usagef("pass --url https://credvane.example.com (or set %s)", EnvURL)
	}
	// An exchange token when one is given, asked for, or stdin is a pipe; otherwise sign in with the browser.
	given := c.conn.tokenLiteral != "" || c.conn.tokenFile != "" || sys.Env(EnvToken) != ""
	if given && *noBrowser {
		return usagef("--no-browser signs in with the browser; it does not take an exchange token")
	}
	browser := !given && !*withToken && (*noBrowser || sys.IsTerminal(sys.Stdin))
	if *withToken && *noBrowser {
		return usagef("--with-token and --no-browser cannot be used together")
	}

	entry := Saved{Store: *store}
	var token, who string
	if browser {
		check, err := NewClient(u, "")
		if err != nil {
			return err
		}
		s, err := browserLogin(check.base, *noBrowser || headless(sys.Env), sys)
		if err != nil {
			return fmt.Errorf("not signed in: %w", err)
		}
		token = s.Token
		expiry := s.Expiry
		entry.Kind, entry.Expiry, entry.Email, entry.Organization = kindSession, &expiry, s.Email, s.Organization
		who = " as " + firstNonEmpty(s.Email, s.Name)
	} else {
		if token, err = c.exchangeToken(); err != nil {
			return err
		}
		if !strings.HasPrefix(token, tokenPrefix) {
			return errors.New("that is not an exchange token (they start with " + tokenPrefix + ")")
		}
	}
	client, err := NewClient(u, token)
	if err != nil {
		return err
	}
	client.session = entry.Kind == kindSession
	specs, err := client.List()
	if err != nil {
		return fmt.Errorf("not saved: %w", err)
	}
	entry.URL = client.base.String()
	where := ""
	if *store == "keychain" {
		if err := sys.Keychain.Set(entry.URL, token); err != nil {
			return fmt.Errorf("not saved: %w (use --store file)", err)
		}
		where = "the " + sys.Keychain.Name()
	} else {
		entry.Token = token
	}
	// A token saved earlier for another address stays in the keychain otherwise.
	if saved != nil && saved.Store == "keychain" && saved.URL != entry.URL && sys.Keychain != nil {
		_ = sys.Keychain.Delete(saved.URL)
	}
	// A session saved earlier is replaced, so end it rather than leave it working until it expires.
	if saved != nil && saved.Kind == kindSession {
		if old, err := savedToken(saved, sys); err == nil && old != "" && old != token {
			_ = endSession(saved.URL, old)
		}
	}
	p, err := save(sys.Env, entry)
	if err != nil {
		return err
	}
	if where == "" {
		where = p
	}
	if entry.Kind == kindSession {
		fmt.Fprintf(sys.Stderr, "Logged in to %s%s until %s. You hold %d %s; saved in %s.\n", client.base, who,
			entry.Expiry.Local().Format("2006-01-02 15:04 MST"), len(specs), plural(len(specs), "credential", "credentials"),
			where)
		return nil
	}
	fmt.Fprintf(sys.Stderr, "Logged in to %s. The token may read %d %s; saved in %s.\n", client.base, len(specs),
		plural(len(specs), "spec", "specs"), where)
	return nil
}

// exchangeToken reads the exchange token for login: from --token, --token-file, $CREDVANE_TOKEN, a prompt or stdin.
func (c *command) exchangeToken() (string, error) {
	sys := c.sys
	switch {
	case c.conn.tokenLiteral != "":
		fmt.Fprintln(sys.Stderr, "warning: a token on the command line can be read from the process list and "+
			"shell history")
		return c.conn.tokenLiteral, nil
	case c.conn.tokenFile != "":
		return c.conn.readTokenFile(c.conn.tokenFile)
	case sys.Env(EnvToken) != "":
		return strings.TrimSpace(sys.Env(EnvToken)), nil
	case sys.IsTerminal(sys.Stdin):
		fmt.Fprint(sys.Stderr, "Exchange token (cst_..., from the Tokens page): ")
		t, err := sys.ReadSecret()
		fmt.Fprintln(sys.Stderr)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(t), nil
	}
	return c.conn.readTokenFile("-")
}

func logout(args []string, sys IO) error {
	fs := flag.NewFlagSet("logout", flag.ContinueOnError)
	fs.SetOutput(sys.Stderr)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	p, err := configPath(sys.Env)
	if err != nil {
		return err
	}
	saved, err := loadSaved(sys.Env)
	ended := false
	if err == nil && saved != nil && saved.Kind == kindSession {
		if token, err := savedToken(saved, sys); err == nil && token != "" {
			if err := endSession(saved.URL, token); err != nil {
				fmt.Fprintf(sys.Stderr, "credvane: could not end the session on Credvane (%v); end it on the Tokens "+
					"page\n", err)
			} else {
				ended = true
			}
		}
	}
	if err == nil && saved != nil && saved.Store == "keychain" && sys.Keychain != nil {
		if err := sys.Keychain.Delete(saved.URL); err != nil {
			fmt.Fprintf(sys.Stderr, "credvane: could not remove the token from the %s: %v\n", sys.Keychain.Name(), err)
		}
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	switch {
	case err == nil && saved == nil:
		fmt.Fprintln(sys.Stderr, "Not logged in; there was nothing to remove.")
	case ended:
		fmt.Fprintln(sys.Stderr, "Logged out. The session is ended.")
	case saved == nil || saved.Kind == kindSession:
		fmt.Fprintln(sys.Stderr, "Logged out.")
	default:
		fmt.Fprintln(sys.Stderr, "Logged out. The token itself still works until it expires; revoke it on the Tokens "+
			"page if it may have leaked.")
	}
	return nil
}

func list(args []string, sys IO) error {
	c := newCommand("ls", sys, false)
	asJSON := c.fs.Bool("json", false, "print JSON")
	pos, err := parse(c.fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usagef("ls takes no arguments")
	}
	client, err := c.conn.resolve()
	if err != nil {
		return err
	}
	specs, err := client.List()
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(sys.Stdout, specs)
	}
	if len(specs) == 0 {
		fmt.Fprintln(sys.Stderr, "Nothing to read: this token may read no specs, or you hold no active credentials.")
		return nil
	}
	w := tabwriter.NewWriter(sys.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "KEY\tNAME\tSOURCE\tAVAILABLE")
	for _, s := range specs {
		avail := "yes"
		if !s.Available {
			avail = "no"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", s.Key, s.Name, s.Source, avail)
	}
	return w.Flush()
}

func get(args []string, sys IO) error {
	c := newCommand("get", sys, true)
	asJSON := c.fs.Bool("json", false, "print the value with its spec, verification and expiry as JSON")
	pos, err := parse(c.fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("get takes one spec key: credvane get deploy-key (several: credvane env or credvane run)")
	}
	m, err := c.masker()
	if err != nil {
		return err
	}
	client, err := c.conn.resolve()
	if err != nil {
		return err
	}
	v, err := client.Get(pos[0])
	if err != nil {
		return err
	}
	if err := m.mask(v.Value); err != nil {
		return err
	}
	tty := sys.IsTerminal(sys.Stdout)
	if tty {
		fmt.Fprintln(sys.Stderr, "warning: printing a credential to the terminal; use credvane run to pass it to a "+
			"program instead")
	}
	if *asJSON {
		return writeJSON(sys.Stdout, v)
	}
	// The value exactly as stored; a newline only on a terminal, so `> file` and $(...) get the value alone.
	fmt.Fprint(sys.Stdout, v.Value)
	if tty {
		fmt.Fprintln(sys.Stdout)
	}
	return nil
}

// selection is the mapping options shared by env and run.
type selection struct {
	credentials multi
	config      string
	all         bool
}

func (s *selection) register(fs *flag.FlagSet) {
	fs.Var(&s.credentials, "credential", "spec-key or spec-key=NAME (repeatable)")
	fs.Var(&s.credentials, "c", "shorthand for --credential")
	fs.StringVar(&s.config, "config", "", "a dotenv file; credvane://spec-key values are read from Credvane")
	fs.BoolVar(&s.all, "all", false, "every spec the token may read that has a credential, named by the default rule")
}

// resolved is one variable with its value.
type resolved struct {
	Entry
	Value string
}

// entries works out which variables to set, from the config file, mappings and --all, without contacting Credvane
// unless --all needs the list.
func (s *selection) entries(positional []string, client func() (*Client, error), sys IO) ([]Entry, error) {
	var file []Entry
	if s.config != "" {
		f, err := os.Open(s.config)
		if err != nil {
			return nil, err
		}
		file, err = ParseDotenv(f, s.config)
		f.Close()
		if err != nil {
			return nil, err
		}
	}
	var flags []Entry
	for _, arg := range append(positional, s.credentials...) {
		e, err := ParseMapping(arg)
		if err != nil {
			return nil, usageError{err}
		}
		flags = append(flags, e)
	}
	entries, err := Merge(file, flags)
	if err != nil {
		return nil, usageError{err}
	}
	if s.all {
		c, err := client()
		if err != nil {
			return nil, err
		}
		specs, err := c.List()
		if err != nil {
			return nil, err
		}
		sort.Slice(specs, func(i, j int) bool { return specs[i].Key < specs[j].Key })
		mapped := map[string]bool{}
		names := map[string]bool{}
		for _, e := range entries {
			mapped[e.Spec] = true
			names[e.Name] = true
		}
		for _, sp := range specs {
			if mapped[sp.Key] || mapped[sp.SpecID] {
				continue
			}
			if !sp.Available {
				fmt.Fprintf(sys.Stderr, "credvane: skipping %s: no active credential\n", sp.Key)
				continue
			}
			n, err := DefaultName(sp.Key)
			if err != nil {
				return nil, err
			}
			if names[n] {
				return nil, fmt.Errorf("--all: %s (from %q) is already set; map it explicitly", n, sp.Key)
			}
			names[n] = true
			entries = append(entries, Entry{Name: n, Spec: sp.Key})
		}
	}
	if len(entries) == 0 && s.all {
		return nil, errors.New("--all: none of the token's specs has an active credential")
	}
	if len(entries) == 0 {
		return nil, usagef("name what to read: a spec key, -c spec-key=NAME, --config FILE or --all")
	}
	return entries, nil
}

// fetch reads every spec once and masks each value, failing on the first error so a program never starts with part
// of its credentials.
func fetch(specs []string, client *Client, m *masker) (map[string]string, error) {
	values := map[string]string{}
	for _, spec := range specs {
		if _, done := values[spec]; done {
			continue
		}
		got, err := client.Get(spec)
		if err != nil {
			return nil, err
		}
		if err := m.mask(got.Value); err != nil {
			return nil, err
		}
		values[spec] = got.Value
	}
	return values, nil
}

func fetchEntries(entries []Entry, client *Client, m *masker) ([]resolved, error) {
	var specs []string
	for _, e := range entries {
		if e.Spec != "" {
			specs = append(specs, e.Spec)
		}
	}
	values, err := fetch(specs, client, m)
	if err != nil {
		return nil, err
	}
	out := make([]resolved, 0, len(entries))
	for _, e := range entries {
		v := e.Plain
		if e.Spec != "" {
			v = values[e.Spec]
		}
		out = append(out, resolved{Entry: e, Value: v})
	}
	return out, nil
}

// lazyClient connects on first use, so usage errors are reported before any token is fetched.
func lazyClient(c *conn) func() (*Client, error) {
	var client *Client
	var err error
	return func() (*Client, error) {
		if client == nil && err == nil {
			client, err = c.resolve()
		}
		return client, err
	}
}

func env(args []string, sys IO) error {
	c := newCommand("env", sys, true)
	var sel selection
	sel.register(c.fs)
	format := c.fs.String("format", "shell", "shell (export lines), dotenv, json, github-env or github-output")
	out := c.fs.String("out", "", "write to FILE (created 0600) instead of stdout; github-env and github-output append "+
		"to $GITHUB_ENV or $GITHUB_OUTPUT")
	pos, err := parse(c.fs, args)
	if err != nil {
		return err
	}
	switch *format {
	case "shell", "dotenv", "json", "github-env", "github-output":
	default:
		return usagef("--format is shell, dotenv, json, github-env or github-output")
	}
	m, err := c.masker()
	if err != nil {
		return err
	}
	connect := lazyClient(c.conn)
	entries, err := sel.entries(pos, connect, sys)
	if err != nil {
		return err
	}
	client, err := connect()
	if err != nil {
		return err
	}
	values, err := fetchEntries(entries, client, m)
	if err != nil {
		return err
	}
	var b strings.Builder
	switch *format {
	case "json":
		obj := map[string]string{}
		for _, v := range values {
			obj[v.Name] = v.Value
		}
		if err := writeJSON(&b, obj); err != nil {
			return err
		}
	case "dotenv":
		for _, v := range values {
			fmt.Fprintf(&b, "%s=%s\n", v.Name, dotenvQuote(v.Value))
		}
	case "github-env", "github-output":
		for _, v := range values {
			delim, err := delimiter(v.Value)
			if err != nil {
				return err
			}
			fmt.Fprintf(&b, "%s<<%s\n%s\n%s\n", v.Name, delim, v.Value, delim)
		}
	default:
		for _, v := range values {
			fmt.Fprintf(&b, "export %s=%s\n", v.Name, shellQuote(v.Value))
		}
	}
	if *format == "github-env" || *format == "github-output" {
		variable := map[string]string{"github-env": "GITHUB_ENV", "github-output": "GITHUB_OUTPUT"}[*format]
		target := firstNonEmpty(*out, sys.Env(variable))
		if target == "" {
			return fmt.Errorf("--format %s appends to $%s, which is not set; pass --out FILE", *format, variable)
		}
		return appendPrivate(target, b.String())
	}
	if *out != "" {
		return writePrivate(*out, []byte(b.String()))
	}
	if sys.IsTerminal(sys.Stdout) {
		fmt.Fprintln(sys.Stderr, "warning: printing credentials to the terminal; use eval \"$(credvane env ...)\", "+
			"--out FILE or credvane run")
	}
	_, err = io.WriteString(sys.Stdout, b.String())
	return err
}

// delimiter is a heredoc delimiter for $GITHUB_ENV that the value cannot end early.
func delimiter(value string) (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	d := "CREDVANE_" + hex.EncodeToString(b)
	if strings.Contains(value, d) {
		return "", errors.New("could not pick a delimiter for $GITHUB_ENV")
	}
	return d, nil
}

// appendPrivate appends to a file, creating it 0600 if it does not exist ($GITHUB_ENV already exists).
func appendPrivate(path, content string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(content); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func run(args []string, sys IO) error {
	ours, command := args, []string(nil)
	for i, a := range args {
		if a == "--" {
			ours, command = args[:i], args[i+1:]
			break
		}
	}
	c := newCommand("run", sys, true)
	var sel selection
	sel.register(c.fs)
	override := c.fs.Bool("override", false, "replace variables already set in the environment")
	pos, err := parse(c.fs, ours)
	if err != nil {
		return err
	}
	if len(command) == 0 {
		return usagef("name the command after --: credvane run deploy-key -- ./deploy.sh")
	}
	m, err := c.masker()
	if err != nil {
		return err
	}
	connect := lazyClient(c.conn)
	entries, err := sel.entries(pos, connect, sys)
	if err != nil {
		return err
	}
	client, err := connect()
	if err != nil {
		return err
	}
	values, err := fetchEntries(entries, client, m)
	if err != nil {
		return err
	}
	childEnv, err := buildEnv(sys.Environ(), values, *override)
	if err != nil {
		return err
	}
	return sys.Exec(command, childEnv)
}

// buildEnv adds the values to the parent environment. A credential whose name is already set is an error unless
// override is set, so a typo cannot silently shadow a real value; a plain value from a config file never replaces
// the parent's (as dotenv tools do). The exchange token is not passed on: the program gets its credentials, not the
// means to read more.
func buildEnv(parent []string, values []resolved, override bool) ([]string, error) {
	env := make([]string, 0, len(parent)+len(values))
	index := map[string]int{}
	for _, kv := range parent {
		name, _, _ := strings.Cut(kv, "=")
		if name == EnvToken {
			continue
		}
		index[name] = len(env)
		env = append(env, kv)
	}
	for _, v := range values {
		kv := v.Name + "=" + v.Value
		i, exists := index[v.Name]
		switch {
		case !exists:
			index[v.Name] = len(env)
			env = append(env, kv)
		case v.Spec == "" && v.FromFile:
			// keep the parent's value
		case override:
			env[i] = kv
		default:
			return nil, fmt.Errorf("%s is already set in the environment; unset it, map the credential to another "+
				"name, or pass --override", v.Name)
		}
	}
	return env, nil
}

func inject(args []string, sys IO) error {
	c := newCommand("inject", sys, true)
	in := c.fs.String("i", "-", "the template; - for stdin")
	out := c.fs.String("o", "-", "where to write; - for stdout, a file is created 0600")
	pos, err := parse(c.fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usagef("inject takes -i TEMPLATE and -o FILE, not arguments")
	}
	var src []byte
	if *in == "-" {
		src, err = io.ReadAll(io.LimitReader(sys.Stdin, 16<<20))
	} else {
		src, err = os.ReadFile(*in)
	}
	if err != nil {
		return err
	}
	name := *in
	if name == "-" {
		name = "stdin"
	}
	refs, err := TemplateRefs(string(src), name)
	if err != nil {
		return err
	}
	if len(refs) == 0 {
		fmt.Fprintf(sys.Stderr, "credvane: %s has no {{ credvane://spec-key }} references\n", name)
	}
	m, err := c.masker()
	if err != nil {
		return err
	}
	values := map[string]string{}
	if len(refs) > 0 {
		client, err := c.conn.resolve()
		if err != nil {
			return err
		}
		if values, err = fetch(refs, client, m); err != nil {
			return err
		}
	}
	filled := FillTemplate(string(src), values)
	if *out != "-" {
		return writePrivate(*out, []byte(filled))
	}
	if sys.IsTerminal(sys.Stdout) && len(refs) > 0 {
		fmt.Fprintln(sys.Stderr, "warning: printing credentials to the terminal; pass -o FILE")
	}
	_, err = io.WriteString(sys.Stdout, filled)
	return err
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
