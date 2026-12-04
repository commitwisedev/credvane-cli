//go:build darwin

package app

import (
	"errors"
	"strings"
)

// macKeychain uses /usr/bin/security. The token is passed through `security -i` on stdin, never as an argument.
type macKeychain struct{}

func systemKeychain() Keychain { return macKeychain{} }

func (macKeychain) Name() string { return "macOS keychain" }

func (macKeychain) Set(account, secret string) error {
	if strings.ContainsAny(secret, " \"'\\\n") || strings.ContainsAny(account, "\"\n") {
		return errors.New("the token or address has characters the keychain command cannot take")
	}
	_, err := runTool("/usr/bin/security", "add-generic-password -U -s "+keychainService+` -a "`+account+`" -w `+
		secret+"\n", "-i")
	return err
}

func (macKeychain) Get(account string) (string, error) {
	out, err := runTool("/usr/bin/security", "", "find-generic-password", "-s", keychainService, "-a", account, "-w")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out), nil
}

func (macKeychain) Delete(account string) error {
	_, err := runTool("/usr/bin/security", "", "delete-generic-password", "-s", keychainService, "-a", account)
	return err
}
