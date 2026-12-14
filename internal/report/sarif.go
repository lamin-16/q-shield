package report

import (
	"encoding/json"
	"io"
	"net/url"
	"strings"

	"github.com/lamin-16/q-shield/internal/engine"
	"github.com/lamin-16/q-shield/internal/rules"
)

type obj = map[string]any

var sarifLevel = map[rules.Severity]string{rules.Critical: "error", rules.High: "error", rules.Low: "note"}

var sarifScore = map[rules.Severity]string{rules.Critical: "9.5", rules.High: "8.0", rules.Low: "2.0"}

func encode(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// WriteSARIF writes a SARIF 2.1.0 log for code scanning tools.
func WriteSARIF(w io.Writer, version string, _ int, findings []engine.Finding) error {
	ruleList, results := []obj{}, []obj{}
	seen := map[string]bool{}
	for _, f := range findings {
		advice := f.Algorithm + " (" + string(f.Threat) + "), replace with " + strings.Join(f.Replacements, ", ")
		if !seen[f.RuleID] {
			seen[f.RuleID] = true
			ruleList = append(ruleList, obj{
				"id":               f.RuleID,
				"shortDescription": obj{"text": advice},
				"properties":       obj{"tags": []string{"security"}, "security-severity": sarifScore[f.Severity]},
			})
		}
		results = append(results, obj{
			"ruleId":  f.RuleID,
			"level":   sarifLevel[f.Severity],
			"message": obj{"text": advice + ". Found: " + f.Match},
			"locations": []obj{{"physicalLocation": obj{
				"artifactLocation": obj{"uri": (&url.URL{Path: f.File}).String()},
				"region":           obj{"startLine": max(1, f.Line)},
			}}},
		})
	}
	return encode(w, obj{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []obj{{
			"tool": obj{"driver": obj{
				"name":           "Q-Shield",
				"version":        version,
				"informationUri": "https://github.com/lamin-16/q-shield",
				"rules":          ruleList,
			}},
			"results": results,
		}},
	})
}
