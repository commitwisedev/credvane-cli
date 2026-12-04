//go:build !linux && !darwin && !windows

package app

func systemKeychain() Keychain { return nil }
