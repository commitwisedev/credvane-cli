//go:build unix

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The real binary: execve, exit codes, and that `run` never prints a value.

const secret = "s3cr3t-line-1\ns3cr3t-line-2"

func build(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "credvane")
	out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput()
	if err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

func server(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer cst_ok" {
			w.WriteHeader(401)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"specKey": "deploy-key", "value": secret})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestRunReplacesTheProcessAndKeepsTheExitCode(t *testing.T) {
	bin, srv := build(t), server(t)
	// The child checks the value itself and exits 7; it prints only its own PID.
	cmd := exec.Command(bin, "run", "deploy-key", "--", "sh", "-c",
		`test "$DEPLOY_KEY" = "$(printf 's3cr3t-line-1\ns3cr3t-line-2')" && test -z "$CREDVANE_TOKEN" && echo $$ && exit 7`)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "CREDVANE_URL=" + srv.URL, "CREDVANE_TOKEN=cst_ok",
		"CREDVANE_CONFIG=" + filepath.Join(t.TempDir(), "login.json")}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Start()
	if err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	err = cmd.Wait()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 7 {
		t.Fatalf("exit %v, stderr %q", err, stderr.String())
	}
	// execve keeps the PID: the shell is the process we started.
	if strings.TrimSpace(stdout.String()) != itoa(pid) {
		t.Fatalf("child pid %q, started %d", stdout.String(), pid)
	}
	if strings.Contains(stdout.String()+stderr.String(), "s3cr3t") {
		t.Fatalf("the value was printed: %q %q", stdout.String(), stderr.String())
	}
}

func TestFailedReadNeverStartsTheCommand(t *testing.T) {
	bin, srv := build(t), server(t)
	marker := filepath.Join(t.TempDir(), "started")
	cmd := exec.Command(bin, "run", "deploy-key", "--", "touch", marker)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "CREDVANE_URL=" + srv.URL, "CREDVANE_TOKEN=cst_revoked",
		"CREDVANE_CONFIG=" + filepath.Join(t.TempDir(), "login.json")}
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Fatalf("exit %v: %s", err, out)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the command ran")
	}
	if strings.Contains(string(out), "s3cr3t") || strings.Contains(string(out), "cst_revoked") {
		t.Fatalf("output leaks: %s", out)
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
