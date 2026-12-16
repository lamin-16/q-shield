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
	{"Phase 0: broken today", "Replace with SHA-256 or SHA-3 wherever the hash protects something. For checksums and other deliberate uses, add a qshield:ignore comment.", rules.Classical, rules.High},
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
		var matched []engine.Finding
		for _, f := range findings {
			if f.Threat == s.threat && f.Severity == s.severity {
				matched = append(matched, f)
			}
		}
		if len(matched) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n## %s\n%s\n\n", s.title, s.advice)
		for _, g := range engine.GroupByFile(matched) {
			fmt.Fprintf(&b, "- [ ] %s %s (%s)\n", g.Where(), g.Finding.Algorithm, g.Finding.Match)
			solidity = solidity || strings.HasSuffix(g.Finding.File, ".sol")
		}
	}
	if solidity {
		b.WriteString("\nSolidity: there is no drop-in post-quantum replacement for ecrecover yet; keep signature checks upgradeable.\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}
