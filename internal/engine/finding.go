// Package engine holds the finding model shared by all scanners.
package engine

import (
	"strings"

	"github.com/lamin-16/q-shield/internal/rules"
)

type Finding struct {
	RuleID       string         `json:"ruleId"`
	Algorithm    string         `json:"algorithm"`
	Threat       rules.Threat   `json:"threat"`
	Severity     rules.Severity `json:"severity"`
	Replacements []string       `json:"replacements"`
	File         string         `json:"file"`
	Line         int            `json:"line"`
	Match        string         `json:"match"`
}

// NewFinding builds a finding for an algorithm detected at file:line.
func NewFinding(a rules.Algorithm, file string, line int) Finding {
	return Finding{
		RuleID:       "QS-" + strings.ToUpper(a.ID),
		Algorithm:    a.Name,
		Threat:       a.Threat,
		Severity:     a.Severity,
		Replacements: a.Replacements,
		File:         file,
		Line:         line,
	}
}
