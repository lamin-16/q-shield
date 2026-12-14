package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/lamin-16/q-shield/internal/rules"
)

var version = "0.2.0-dev"

const usage = "usage: qshield version | rules | check <algorithm>"

func describe(a rules.Algorithm) string {
	return fmt.Sprintf("%-15s %-8s %-16s -> %s", a.Name, a.Severity, a.Threat, strings.Join(a.Replacements, ", "))
}

func run(args []string, out io.Writer) int {
	switch {
	case len(args) == 1 && args[0] == "version":
		fmt.Fprintln(out, "qshield", version)
		return 0
	case len(args) == 1 && args[0] == "rules":
		for _, a := range rules.All() {
			fmt.Fprintln(out, describe(a))
		}
		return 0
	case len(args) == 2 && args[0] == "check":
		a, ok := rules.Lookup(args[1])
		if !ok {
			fmt.Fprintln(out, "no rule for", args[1])
			return 0
		}
		fmt.Fprintln(out, describe(a))
		return 1
	}
	fmt.Fprintln(out, usage)
	return 2
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}
