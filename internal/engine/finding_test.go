package engine

import (
	"testing"

	"github.com/lamin-16/q-shield/internal/rules"
)

func TestNewFinding(t *testing.T) {
	a, ok := rules.Lookup("RS256")
	if !ok {
		t.Fatal("RS256 not found")
	}
	f := NewFinding(a, "auth.go", 7)
	if f.RuleID != "QS-RSA" || f.Line != 7 || f.Severity != rules.Critical {
		t.Fatalf("unexpected finding: %+v", f)
	}
}
