package roadmap

import (
	"bytes"
	"strings"
	"testing"

	"github.com/lamin-16/q-shield/internal/engine"
	"github.com/lamin-16/q-shield/internal/rules"
)

func TestWrite(t *testing.T) {
	a, ok := rules.Lookup("rsa")
	if !ok {
		t.Fatal("no rsa rule")
	}
	var out bytes.Buffer
	if err := Write(&out, []engine.Finding{engine.NewFinding(a, "a.go", 1)}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Phase 1") || strings.Contains(out.String(), "Phase 2") {
		t.Fatalf("unexpected roadmap: %s", out.String())
	}
}
