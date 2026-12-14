package report

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/lamin-16/q-shield/internal/engine"
	"github.com/lamin-16/q-shield/internal/rules"
)

func TestSARIFAndCBOM(t *testing.T) {
	a, ok := rules.Lookup("rsa")
	if !ok {
		t.Fatal("no rsa rule")
	}
	findings := []engine.Finding{engine.NewFinding(a, "a.go", 3), engine.NewFinding(a, "b.go", 9)}

	var sarif, cbom bytes.Buffer
	if err := WriteSARIF(&sarif, "test", 2, findings); err != nil {
		t.Fatal(err)
	}
	if err := WriteCBOM(&cbom, "test", 2, findings); err != nil {
		t.Fatal(err)
	}
	var s struct {
		Runs []struct {
			Results []any `json:"results"`
		} `json:"runs"`
	}
	var c struct {
		Components []any `json:"components"`
	}
	if err := json.Unmarshal(sarif.Bytes(), &s); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(cbom.Bytes(), &c); err != nil {
		t.Fatal(err)
	}
	if len(s.Runs) != 1 || len(s.Runs[0].Results) != 2 || len(c.Components) != 1 {
		t.Fatalf("sarif=%s cbom=%s", sarif.String(), cbom.String())
	}
}
