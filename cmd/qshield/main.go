package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/lamin-16/q-shield/internal/engine"
	"github.com/lamin-16/q-shield/internal/report"
	"github.com/lamin-16/q-shield/internal/rules"
	"github.com/lamin-16/q-shield/internal/scanners/certs"
	"github.com/lamin-16/q-shield/internal/scanners/jwt"
	"github.com/lamin-16/q-shield/internal/scanners/source"
)

var version = "0.12.0"

const usage = "usage: qshield version | rules | check <algorithm> | scan [--json|--sarif|--cbom|--html|--map|--badge] <path> | scan --fail-on=<level> <path> | index <hosts-file> | tls <host[:port]> | roadmap <path>"

var formats = map[string]func(io.Writer, string, int, []engine.Finding) error{
	"--json":  report.WriteJSON,
	"--sarif": report.WriteSARIF,
	"--cbom":  report.WriteCBOM,
	"--html":  report.WriteHTML,
}

func describe(a rules.Algorithm) string {
	return fmt.Sprintf("%-15s %-8s %-16s -> %s", a.Name, a.Severity, a.Threat, strings.Join(a.Replacements, ", "))
}

func scan(path, format string, out io.Writer) int {
	findings, files, err := engine.Run(path, source.Scanner{}, certs.Scanner{}, jwt.Scanner{})
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	if write, ok := formats[format]; ok {
		if err := write(out, version, files, findings); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
	} else {
		for _, f := range findings {
			fmt.Fprintf(out, "%-8s %-14s %s:%d (%s)\n", f.Severity, f.Algorithm, f.File, f.Line, f.Match)
		}
		fmt.Fprintf(out, "%d findings in %d files\n", len(findings), files)
	}
	if len(findings) > 0 {
		return 1
	}
	return 0
}

func probe(address string, out io.Writer) int {
	findings, summary, err := certs.ProbeTLS(address, 10*time.Second)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	fmt.Fprintln(out, summary)
	for _, f := range findings {
		fmt.Fprintf(out, "%-8s %-14s %s\n", f.Severity, f.Algorithm, f.Match)
	}
	if len(findings) > 0 {
		return 1
	}
	return 0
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
	case len(args) == 2 && args[0] == "scan":
		return scan(args[1], "", out)
	case len(args) == 3 && args[0] == "scan" && formats[args[1]] != nil:
		return scan(args[2], args[1], out)
	case len(args) == 2 && args[0] == "roadmap":
		return plan(args[1], out)
	case len(args) == 3 && args[0] == "scan" && strings.HasPrefix(args[1], "--fail-on="):
		return gate(args[2], strings.TrimPrefix(args[1], "--fail-on="), out)
	case len(args) == 2 && args[0] == "index":
		return index(args[1], out)
	case len(args) == 2 && args[0] == "tls":
		return probe(args[1], out)
	}
	fmt.Fprintln(out, usage)
	return 2
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}
