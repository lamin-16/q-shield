package main

import (
	"fmt"
	"io"

	"github.com/lamin-16/q-shield/internal/engine"
)

// printFindings writes one line per algorithm and file, then the totals.
func printFindings(out io.Writer, findings []engine.Finding, files int) {
	for _, g := range engine.GroupByFile(findings) {
		fmt.Fprintf(out, "%-8s %-14s %s (%s)\n", g.Finding.Severity, g.Finding.Algorithm, g.Where(), g.Finding.Match)
	}
	fmt.Fprintf(out, "%d findings in %d files\n", len(findings), files)
}
