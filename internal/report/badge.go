package report

import (
	"fmt"
	"io"

	"github.com/lamin-16/q-shield/internal/engine"
)

// WriteBadge writes a small SVG badge with the readiness grade.
func WriteBadge(w io.Writer, _ string, _ int, findings []engine.Finding) error {
	score, grade := Score(findings)
	color := "#e05d44"
	switch {
	case score >= 90:
		color = "#3ddc97"
	case score >= 50:
		color = "#ffa62b"
	}
	label, value := "PQC readiness", fmt.Sprintf("%s %d", grade, score)
	lw, vw := 14+7*len(label), 14+8*len(value)
	_, err := fmt.Fprintf(w, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="20" role="img" aria-label="%s: %s">
<rect width="%d" height="20" rx="3" fill="#0b0b0f"/>
<rect x="%d" width="%d" height="20" rx="3" fill="%s"/>
<g font-family="Verdana,sans-serif" font-size="11" text-anchor="middle">
<text x="%d" y="14" fill="#e8e1c8">%s</text>
<text x="%d" y="14" fill="#0b0b0f" font-weight="700">%s</text>
</g></svg>
`, lw+vw, label, value, lw, lw, vw, color, lw/2, label, lw+vw/2, value)
	return err
}
