//go:build linux

package app

import (
	"errors"
	"os"
	"os/exec"
	"strings"
)

// secretService uses libsecret's secret-tool (GNOME Keyring, KWallet and others over the Secret Service API).
type secretService struct{ path string }

func systemKeychain() Keychain {
	path, err := exec.LookPath("secret-tool")
	if err != nil || os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
		return nil
	}
	return secretService{path}
}

func (s secretService) Name() string { return "Secret Service keyring" }

func (s secretService) Set(account, secret string) error {
	_, err := runTool(s.path, secret, "store", "--label=Credvane exchange token ("+account+")",
		"service", keychainService, "account", account)
	return err
}

func (s secretService) Get(account string) (string, error) {
	out, err := runTool(s.path, "", "lookup", "service", keychainService, "account", account)
	if err != nil {
		return "", err
	}
	if out = strings.TrimSpace(out); out == "" {
		return "", errors.New("no token saved for " + account)
	}
	return out, nil
}

func (s secretService) Delete(account string) error {
	_, err := runTool(s.path, "", "clear", "service", keychainService, "account", account)
	return err
}
