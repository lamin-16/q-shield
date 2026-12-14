package report

import (
	"html/template"
	"io"
	"strings"

	"github.com/lamin-16/q-shield/internal/engine"
)

var page = template.Must(template.New("report").Funcs(template.FuncMap{
	"join": func(s []string) string { return strings.Join(s, ", ") },
}).Parse(`<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Q-Shield Report</title>
<style>
:root{color-scheme:light dark}
body{font:15px system-ui,sans-serif;max-width:60rem;margin:auto;padding:1rem}
.cards{display:flex;gap:.5rem;flex-wrap:wrap}
.card{border:1px solid #8886;border-radius:.5rem;padding:.5rem 1rem}
.item{border-left:4px solid #888;padding:.5rem .75rem;margin:.75rem 0;overflow-wrap:anywhere}
.critical{border-left-color:#c62828}.high{border-left-color:#ef6c00}.low{border-left-color:#2e7d32}
</style>
<h1>Q-Shield PQC Readiness</h1>
<p>Version {{.Version}} · {{.Files}} files scanned · {{len .Findings}} findings</p>
<div class="cards">
<div class="card">Critical: {{index .Summary "critical"}}</div>
<div class="card">High: {{index .Summary "high"}}</div>
<div class="card">Low: {{index .Summary "low"}}</div>
</div>
{{range .Findings}}<div class="item {{.Severity}}">
<strong>{{.Algorithm}}</strong> · {{.Severity}}<br>
<code>{{.File}}:{{.Line}}</code> — {{.Match}}<br>
Replace with: {{join .Replacements}}
</div>
{{else}}<p>No findings. This does not prove the code is quantum-safe.</p>
{{end}}</html>
`))

// WriteHTML writes a self-contained report; html/template escapes scanned content.
func WriteHTML(w io.Writer, version string, files int, findings []engine.Finding) error {
	summary := map[string]int{}
	for _, f := range findings {
		summary[string(f.Severity)]++
	}
	return page.Execute(w, struct {
		Version  string
		Files    int
		Summary  map[string]int
		Findings []engine.Finding
	}{version, files, summary, findings})
}
