//go:build !windows
// +build !windows

// Version de développement (test CLI sous Linux) : mêmes commandes que l'exe Windows.
package main

import (
	"os"

	"github.com/altessproduction/BinToFwsc/core"
)

func main() {
	if len(os.Args) > 1 {
		os.Exit(core.RunCLI(os.Args[1:]))
	}
	os.Exit(core.RunCLI(nil))
}
