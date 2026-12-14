package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/lamin-16/q-shield/internal/engine"
)

func TestHTMLEscapes(t *testing.T) {
	var out bytes.Buffer
	findings := []engine.Finding{{File: "<script>x</script>.js", Line: 1, Severity: "high"}}
	if err := WriteHTML(&out, "test", 1, findings); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "<script>x") || !strings.Contains(out.String(), "High: 1") {
		t.Fatalf("unexpected HTML: %s", out.String())
	}
}
