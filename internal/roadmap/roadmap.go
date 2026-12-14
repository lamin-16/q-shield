// Package roadmap turns findings into an ordered migration plan.
package roadmap

import (
	"fmt"
	"io"
	"strings"

	"github.com/lamin-16/q-shield/internal/engine"
	"github.com/lamin-16/q-shield/internal/rules"
)

var stages = []struct {
	title, advice string
	threat        rules.Threat
	severity      rules.Severity
}{
	{"Phase 0: broken today", "Replace with SHA-256 or SHA-3.", rules.Classical, rules.High},
	{"Phase 1: key exchange and encryption (harvest now, decrypt later)", "Move to hybrid X25519MLKEM768 or ML-KEM. Check whether each RSA use is encryption or signing.", rules.Shor, rules.Critical},
	{"Phase 2: signatures and identities", "Plan for ML-DSA or SLH-DSA as libraries and CAs support them.", rules.Shor, rules.High},
	{"Phase 3: symmetric margin", "Prefer AES-256.", rules.Grover, rules.Low},
}

// Write renders the plan as a Markdown checklist.
func Write(w io.Writer, findings []engine.Finding) error {
	var b strings.Builder
	b.WriteString("# Q-Shield migration roadmap\n\nNIST IR 8547 (draft): deprecate 112-bit public-key algorithms after 2030, disallow quantum-vulnerable ones after 2035.\n")
	solidity := false
	for _, s := range stages {
		var items strings.Builder
		for _, f := range findings {
			if f.Threat == s.threat && f.Severity == s.severity {
				fmt.Fprintf(&items, "- [ ] %s:%d %s (%s)\n", f.File, f.Line, f.Algorithm, f.Match)
				solidity = solidity || strings.HasSuffix(f.File, ".sol")
			}
		}
		if items.Len() > 0 {
			fmt.Fprintf(&b, "\n## %s\n%s\n\n%s", s.title, s.advice, items.String())
		}
	}
	if solidity {
		b.WriteString("\nSolidity: there is no drop-in post-quantum replacement for ecrecover yet; keep signature checks upgradeable.\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}
