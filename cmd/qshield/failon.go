package main

import (
	"fmt"
	"io"
	"os"

	"github.com/lamin-16/q-shield/internal/engine"
	"github.com/lamin-16/q-shield/internal/scanners/certs"
	"github.com/lamin-16/q-shield/internal/scanners/jwt"
	"github.com/lamin-16/q-shield/internal/scanners/source"
)

var rank = map[string]int{"low": 1, "high": 2, "critical": 3}

// gate prints the findings and returns 1 only at or above the chosen severity.
func gate(path, level string, out io.Writer) int {
	limit, ok := rank[level]
	if !ok {
		fmt.Fprintln(os.Stderr, "error: --fail-on must be low, high or critical")
		return 2
	}
	findings, files, err := engine.Run(path, source.Scanner{}, certs.Scanner{}, jwt.Scanner{})
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	worst := 0
	for _, f := range findings {
		fmt.Fprintf(out, "%-8s %-14s %s:%d (%s)\n", f.Severity, f.Algorithm, f.File, f.Line, f.Match)
		worst = max(worst, rank[string(f.Severity)])
	}
	fmt.Fprintf(out, "%d findings in %d files\n", len(findings), files)
	if worst >= limit {
		return 1
	}
	return 0
}
