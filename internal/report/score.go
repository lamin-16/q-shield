package report

import "github.com/lamin-16/q-shield/internal/engine"

// Score is a heuristic: each algorithm costs points once, by its worst use.
func Score(findings []engine.Finding) (int, string) {
	worst := map[string]int{}
	for _, f := range findings {
		worst[f.RuleID] = max(worst[f.RuleID], penalty[f.Severity])
	}
	score := 100
	for _, p := range worst {
		score -= p
	}
	score = max(0, score)
	switch {
	case score >= 90:
		return score, "A"
	case score >= 75:
		return score, "B"
	case score >= 50:
		return score, "C"
	case score >= 25:
		return score, "D"
	}
	return score, "F"
}
