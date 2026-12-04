//go:build !unix

package app

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
)

// execCommand runs the command and exits with its code: there is no execve here. Interrupts are left to the child.
func execCommand(argv []string, env []string) error {
	path, err := lookPath(argv[0])
	if err != nil {
		return err
	}
	cmd := exec.Command(path, argv[1:]...)
	cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = env, os.Stdin, os.Stdout, os.Stderr
	signal.Ignore(os.Interrupt)
	err = cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exitError{exit.ExitCode()}
	}
	if err != nil {
		return err
	}
	return exitError{0}
}
