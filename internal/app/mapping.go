package app

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// RefScheme marks a value in a config file that Credvane resolves: NAME=credvane://spec-key.
const RefScheme = "credvane://"

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Entry is one environment variable to set: either from a spec (Spec != "") or a plain value from a config file.
type Entry struct {
	Name  string
	Spec  string
	Plain string
	// FromFile marks entries read from a config file; their plain values do not replace the parent environment.
	FromFile bool
}

// DefaultName turns a spec key into an environment variable name: uppercase, with '-' and '.' as '_'.
func DefaultName(spec string) (string, error) {
	n := strings.ToUpper(strings.NewReplacer("-", "_", ".", "_").Replace(spec))
	if !envName.MatchString(n) {
		return "", fmt.Errorf("spec %q does not make a valid variable name; map it explicitly: %s=NAME", spec, spec)
	}
	return n, nil
}

// ParseMapping reads `spec` or `spec=NAME`.
func ParseMapping(arg string) (Entry, error) {
	spec, name, explicit := strings.Cut(arg, "=")
	if spec == "" {
		return Entry{}, fmt.Errorf("%q: expected spec-key or spec-key=NAME", arg)
	}
	if !explicit {
		n, err := DefaultName(spec)
		if err != nil {
			return Entry{}, err
		}
		return Entry{Name: n, Spec: spec}, nil
	}
	if !envName.MatchString(name) {
		return Entry{}, fmt.Errorf("%q is not a valid environment variable name", name)
	}
	return Entry{Name: name, Spec: spec}, nil
}

// ParseDotenv reads a dotenv file. A value of the form credvane://spec-key is resolved from Credvane; other values
// are kept as they are. Supported: comments, blank lines, an optional `export `, and single- or double-quoted
// values on one line.
func ParseDotenv(r io.Reader, file string) ([]Entry, error) {
	var out []Entry
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		text = strings.TrimSpace(strings.TrimPrefix(text, "export "))
		name, raw, ok := strings.Cut(text, "=")
		name = strings.TrimSpace(name)
		if !ok || !envName.MatchString(name) {
			return nil, fmt.Errorf("%s:%d: expected NAME=value", file, line)
		}
		value, err := unquote(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", file, line, err)
		}
		if spec, isRef := strings.CutPrefix(value, RefScheme); isRef {
			if spec == "" || strings.ContainsAny(spec, "/?# ") {
				return nil, fmt.Errorf("%s:%d: %q is not a spec reference; use %sspec-key", file, line, value, RefScheme)
			}
			out = append(out, Entry{Name: name, Spec: spec, FromFile: true})
		} else {
			out = append(out, Entry{Name: name, Plain: value, FromFile: true})
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return out, nil
}

func unquote(v string) (string, error) {
	if v == "" {
		return "", nil
	}
	switch v[0] {
	case '\'':
		end := strings.IndexByte(v[1:], '\'')
		if end < 0 {
			return "", fmt.Errorf("unterminated quote (multi-line values are not supported)")
		}
		return v[1 : end+1], nil
	case '"':
		var b strings.Builder
		for i := 1; i < len(v); i++ {
			c := v[i]
			if c == '"' {
				return b.String(), nil
			}
			if c == '\\' && i+1 < len(v) {
				i++
				switch v[i] {
				case 'n':
					b.WriteByte('\n')
				case 'r':
					b.WriteByte('\r')
				case 't':
					b.WriteByte('\t')
				default:
					b.WriteByte(v[i])
				}
				continue
			}
			b.WriteByte(c)
		}
		return "", fmt.Errorf("unterminated quote (multi-line values are not supported)")
	}
	if i := strings.Index(v, " #"); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	return v, nil
}

// Merge combines a config file's entries with mappings from the command line. A command-line mapping replaces a file
// entry of the same name; two different sources for one name on the command line is an error.
func Merge(file, flags []Entry) ([]Entry, error) {
	out := append([]Entry(nil), file...)
	index := map[string]int{}
	for i, e := range out {
		index[e.Name] = i
	}
	seen := map[string]string{}
	for _, e := range flags {
		if prev, dup := seen[e.Name]; dup && prev != e.Spec {
			return nil, fmt.Errorf("%s is mapped twice (from %q and %q)", e.Name, prev, e.Spec)
		}
		seen[e.Name] = e.Spec
		if i, ok := index[e.Name]; ok {
			out[i] = e
			continue
		}
		index[e.Name] = len(out)
		out = append(out, e)
	}
	return out, nil
}

// Quoting for `credvane env`.

func shellQuote(v string) string {
	return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
}

func dotenvQuote(v string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`, "$", `\$`)
	return `"` + r.Replace(v) + `"`
}

// Templates for `credvane inject`: {{ credvane://spec-key }}, with optional spaces inside the braces.

var templateRef = regexp.MustCompile(`\{\{\s*(credvane://[^\s{}]*)\s*\}\}`)

// TemplateRefs returns the spec keys a template references, in order of first use.
func TemplateRefs(src, file string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, m := range templateRef.FindAllStringSubmatch(src, -1) {
		spec := strings.TrimPrefix(m[1], RefScheme)
		if spec == "" || strings.ContainsAny(spec, "/?#") {
			return nil, fmt.Errorf("%s: %q is not a spec reference; use {{ %sspec-key }}", file, m[0], RefScheme)
		}
		if !seen[spec] {
			seen[spec] = true
			out = append(out, spec)
		}
	}
	return out, nil
}

// FillTemplate replaces each reference with its value. Everything else is left exactly as it was.
func FillTemplate(src string, values map[string]string) string {
	return templateRef.ReplaceAllStringFunc(src, func(ref string) string {
		m := templateRef.FindStringSubmatch(ref)
		return values[strings.TrimPrefix(m[1], RefScheme)]
	})
}
