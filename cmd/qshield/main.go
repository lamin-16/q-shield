package main

import (
	"fmt"
	"io"
	"os"
)

var version = "0.1.0-dev"

func run(args []string, out io.Writer) int {
	if len(args) == 1 && args[0] == "version" {
		fmt.Fprintln(out, "qshield", version)
		return 0
	}
	fmt.Fprintln(out, "usage: qshield version")
	return 2
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}
