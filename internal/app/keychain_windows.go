//go:build windows

package app

import (
	"errors"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// winCred uses the Windows Credential Manager (generic credentials).
type winCred struct{}

func systemKeychain() Keychain { return winCred{} }

func (winCred) Name() string { return "Windows Credential Manager" }

var (
	advapi32   = windows.NewLazySystemDLL("advapi32.dll")
	credWrite  = advapi32.NewProc("CredWriteW")
	credRead   = advapi32.NewProc("CredReadW")
	credDelete = advapi32.NewProc("CredDeleteW")
	credFree   = advapi32.NewProc("CredFree")
)

const credTypeGeneric = 1
const credPersistLocalMachine = 2

type credential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        windows.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

func target(account string) (*uint16, error) {
	return syscall.UTF16PtrFromString(keychainService + ":" + account)
}

func (winCred) Set(account, secret string) error {
	name, err := target(account)
	if err != nil {
		return err
	}
	blob := []byte(secret)
	if len(blob) == 0 {
		return errors.New("empty token")
	}
	c := credential{Type: credTypeGeneric, TargetName: name, CredentialBlobSize: uint32(len(blob)),
		CredentialBlob: &blob[0], Persist: credPersistLocalMachine}
	if r, _, err := credWrite.Call(uintptr(unsafe.Pointer(&c)), 0); r == 0 {
		return err
	}
	return nil
}

func (winCred) Get(account string) (string, error) {
	name, err := target(account)
	if err != nil {
		return "", err
	}
	var p *credential
	if r, _, err := credRead.Call(uintptr(unsafe.Pointer(name)), credTypeGeneric, 0, uintptr(unsafe.Pointer(&p))); r == 0 {
		return "", err
	}
	defer credFree.Call(uintptr(unsafe.Pointer(p)))
	return string(unsafe.Slice(p.CredentialBlob, p.CredentialBlobSize)), nil
}

func (winCred) Delete(account string) error {
	name, err := target(account)
	if err != nil {
		return err
	}
	if r, _, err := credDelete.Call(uintptr(unsafe.Pointer(name)), credTypeGeneric, 0); r == 0 {
		return err
	}
	return nil
}
