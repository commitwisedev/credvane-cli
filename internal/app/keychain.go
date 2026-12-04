package app

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
)

// Keychain keeps the exchange token in the operating system's credential store, keyed by Credvane's address.
type Keychain interface {
	Name() string
	Set(account, secret string) error
	Get(account string) (string, error)
	Delete(account string) error
}

// keychainService is the service name entries are stored under.
const keychainService = "credvane-cli"

// runTool runs a keychain tool with the secret, if any, on stdin, so it never appears in the process list.
func runTool(name string, stdin string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errOut.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("%s: %s", name, msg)
	}
	return out.String(), nil
}
