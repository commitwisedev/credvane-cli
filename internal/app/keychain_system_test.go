package app

import (
	"os"
	"testing"
)

// The real OS keychain, only when asked: CREDVANE_KEYCHAIN_TEST=1 go test -run TestSystemKeychain ./internal/app.
// It stores one entry for https://keychain-test.invalid and removes it.
func TestSystemKeychain(t *testing.T) {
	if os.Getenv("CREDVANE_KEYCHAIN_TEST") != "1" {
		t.Skip("set CREDVANE_KEYCHAIN_TEST=1 to use the real keychain")
	}
	kc := systemKeychain()
	if kc == nil {
		t.Fatal("no keychain on this system")
	}
	const account, secret = "https://keychain-test.invalid", "cst_keychain-test-value"
	if err := kc.Set(account, secret); err != nil {
		t.Fatal(err)
	}
	defer kc.Delete(account)
	got, err := kc.Get(account)
	if err != nil || got != secret {
		t.Fatalf("got %q, %v", got, err)
	}
	if err := kc.Set(account, secret+"-2"); err != nil {
		t.Fatal(err)
	}
	if got, _ := kc.Get(account); got != secret+"-2" {
		t.Fatalf("replace: %q", got)
	}
	if err := kc.Delete(account); err != nil {
		t.Fatal(err)
	}
	if _, err := kc.Get(account); err == nil {
		t.Fatal("still there after delete")
	}
}
