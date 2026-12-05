package app

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// masker registers values with the CI platform's log masking before the CLI hands them on, so a value a program
// prints later shows as *** in the build log. Platforms:
//
//   - GitHub, Gitea and Forgejo Actions: a ::add-mask:: workflow command per line, on stderr (stdout may be a
//     $(...) capture).
//   - Buildkite: `buildkite-agent redactor add`, with the value on stdin.
//   - GitLab CI and everything else: nothing; GitLab only masks variables defined in its settings.
type masker struct {
	platform string // "github", "buildkite" or ""
	sys      IO
}

func newMasker(mode string, sys IO) (*masker, error) {
	switch mode {
	case "", "auto":
	case "none":
		return &masker{sys: sys}, nil
	case "github", "buildkite":
		return &masker{platform: mode, sys: sys}, nil
	default:
		return nil, usagef("--mask is auto, github, buildkite or none, not %q", mode)
	}
	env := sys.Env
	switch {
	case env("GITHUB_ACTIONS") == "true" || env("GITEA_ACTIONS") == "true" || env("FORGEJO_ACTIONS") == "true":
		return &masker{platform: "github", sys: sys}, nil
	case env("BUILDKITE") == "true":
		return &masker{platform: "buildkite", sys: sys}, nil
	}
	return &masker{sys: sys}, nil
}

// lines is what to mask: the whole value and, for a multi-line value such as a private key, each line, because the
// platforms match log output line by line.
func lines(value string) []string {
	out := []string{}
	for _, l := range strings.Split(strings.ReplaceAll(value, "\r\n", "\n"), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func (m *masker) mask(value string) error {
	if m.platform == "" || value == "" {
		return nil
	}
	switch m.platform {
	case "github":
		for _, l := range lines(value) {
			// Workflow command data is percent-escaped.
			esc := strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(l)
			fmt.Fprintf(m.sys.Stderr, "::add-mask::%s\n", esc)
		}
	case "buildkite":
		agent, err := exec.LookPath("buildkite-agent")
		if err != nil {
			return errors.New("cannot mask the value in the build log: buildkite-agent is not on PATH (pass --mask none " +
				"to read anyway)")
		}
		for _, l := range append([]string{value}, lines(value)...) {
			cmd := exec.Command(agent, "redactor", "add")
			cmd.Stdin = strings.NewReader(l)
			if out, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("buildkite-agent redactor add failed: %w: %s", err, strings.TrimSpace(string(out)))
			}
		}
	}
	return nil
}
