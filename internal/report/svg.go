package report

import (
	"fmt"
	"html"
	"io"
	"math"
	"strings"

	"github.com/lamin-16/q-shield/internal/engine"
	"github.com/lamin-16/q-shield/internal/rules"
)

const maxMapFiles = 24

var colors = map[rules.Severity]string{rules.Critical: "#ff4d5e", rules.High: "#ffa62b", rules.Low: "#3ddc97"}

var penalty = map[rules.Severity]int{rules.Critical: 25, rules.High: 15, rules.Low: 5}

// Score is a heuristic: every distinct algorithm found costs points.
func Score(findings []engine.Finding) (int, string) {
	score, seen := 100, map[string]bool{}
	for _, f := range findings {
		if !seen[f.RuleID] {
			seen[f.RuleID] = true
			score -= penalty[f.Severity]
		}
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

func ring(i, n int, rx, ry, turn float64) [2]float64 {
	a := 2*math.Pi*(float64(i)+turn)/float64(n) - math.Pi/2
	return [2]float64{500 + rx*math.Cos(a), 370 + ry*math.Sin(a)}
}

func tail(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return "…" + string(r[len(r)-n:])
}

// WriteMap draws an animated threat map: score, algorithms, then files.
func WriteMap(w io.Writer, version string, files int, findings []engine.Finding) error {
	var ids, paths []string
	algo := map[string]engine.Finding{}
	count := map[string]int{}
	known := map[string]bool{}
	for _, f := range findings {
		if count[f.RuleID] == 0 {
			ids = append(ids, f.RuleID)
			algo[f.RuleID] = f
		}
		count[f.RuleID]++
		if !known[f.File] {
			known[f.File] = true
			paths = append(paths, f.File)
		}
	}
	hidden := max(0, len(paths)-maxMapFiles)
	paths = paths[:len(paths)-hidden]

	var b strings.Builder
	line := func(from, to [2]float64, color string) {
		fmt.Fprintf(&b, `<line class="l" x1="%.0f" y1="%.0f" x2="%.0f" y2="%.0f" stroke="%s"/>`+"\n", from[0], from[1], to[0], to[1], color)
	}
	dot := func(p [2]float64, r int, color, class string) {
		fmt.Fprintf(&b, `<circle class="%s" cx="%.0f" cy="%.0f" r="%d" fill="%s"/>`+"\n", class, p[0], p[1], r, color)
	}
	text := func(x, y float64, style, s string) {
		fmt.Fprintf(&b, `<text x="%.0f" y="%.0f" style="%s">%s</text>`+"\n", x, y, style, html.EscapeString(s))
	}
	b.WriteString(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1000 740" width="1000" height="740">
<style>text{font-family:system-ui,sans-serif;font-size:13px;fill:#e8e1c8;text-anchor:middle}.l{stroke-width:1.5;stroke-dasharray:6 6;opacity:.6;animation:f 1.5s linear infinite}.p{animation:p 1.8s ease-in-out infinite}@keyframes f{to{stroke-dashoffset:-24}}@keyframes p{50%{opacity:.55}}</style>
<rect width="1000" height="740" rx="24" fill="#0b0b0f"/>
`)
	center := [2]float64{500, 370}
	algoAt := map[string][2]float64{}
	fileAt := map[string][2]float64{}
	for i, id := range ids {
		algoAt[id] = ring(i, len(ids), 180, 150, 0)
		line(center, algoAt[id], colors[algo[id].Severity])
	}
	for i, p := range paths {
		fileAt[p] = ring(i, len(paths), 360, 290, 0.5)
	}
	drawn := map[string]bool{}
	for _, f := range findings {
		key := f.RuleID + " " + f.File
		to, ok := fileAt[f.File]
		if ok && !drawn[key] {
			drawn[key] = true
			line(algoAt[f.RuleID], to, colors[f.Severity])
		}
	}
	for _, id := range ids {
		f, p := algo[id], algoAt[id]
		r := 22 + 2*min(count[id], 10)
		class := ""
		if f.Severity == rules.Critical {
			class = "p"
		}
		dot(p, r, colors[f.Severity], class)
		text(p[0], p[1]+5, "fill:#0b0b0f;font-weight:700", fmt.Sprint(count[id]))
		text(p[0], p[1]+float64(r)+16, "font-weight:700", f.Algorithm)
	}
	for _, path := range paths {
		p := fileAt[path]
		dot(p, 7, "#d4af37", "")
		text(p[0], p[1]+22, "", tail(path, 28))
	}
	score, grade := Score(findings)
	tone := "#ff4d5e"
	if score >= 90 {
		tone = "#3ddc97"
	} else if score >= 50 {
		tone = "#ffa62b"
	}
	fmt.Fprintf(&b, `<circle cx="500" cy="370" r="62" fill="#15151c" stroke="%s" stroke-width="5"/>`+"\n", tone)
	text(500, 374, "font-size:36px;font-weight:800;fill:"+tone, fmt.Sprint(score))
	text(500, 400, "", "grade "+grade)
	if hidden > 0 {
		text(500, 30, "", fmt.Sprintf("+%d more files not drawn", hidden))
	}
	text(500, 722, "", fmt.Sprintf("Q-Shield %s · %d findings · %d files · heuristic score", version, len(findings), files))
	b.WriteString("</svg>\n")
	_, err := io.WriteString(w, b.String())
	return err
}
