//go:build unix

package app

import "syscall"

// execCommand replaces this process with the command (execve), so signals and the exit code reach it directly and
// it can be PID 1 in a container.
func execCommand(argv []string, env []string) error {
	path, err := lookPath(argv[0])
	if err != nil {
		return err
	}
	return syscall.Exec(path, argv, env)
}
