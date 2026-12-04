// Command credvane reads your credentials from Credvane with an exchange token and hands them to programs.
//
//	go install credvane.dev/cli/cmd/credvane@latest
package main

import (
	"os"

	"credvane.dev/cli/internal/app"
)

func main() {
	os.Exit(app.Main(os.Args[1:], app.System()))
}
