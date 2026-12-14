// Package report renders scan results.
package report

import (
	"encoding/json"
	"io"

	"github.com/lamin-16/q-shield/internal/engine"
	"github.com/lamin-16/q-shield/internal/rules"
)

type Report struct {
	Tool         string                 `json:"tool"`
	Version      string                 `json:"version"`
	FilesScanned int                    `json:"filesScanned"`
	Summary      map[rules.Severity]int `json:"summary"`
	Findings     []engine.Finding       `json:"findings"`
}

// WriteJSON writes the findings as an indented JSON report.
func WriteJSON(w io.Writer, version string, files int, findings []engine.Finding) error {
	r := Report{"qshield", version, files, map[rules.Severity]int{}, findings}
	for _, f := range findings {
		r.Summary[f.Severity]++
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}
