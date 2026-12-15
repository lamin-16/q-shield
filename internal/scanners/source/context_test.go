package source

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/lamin-16/q-shield/internal/rules"
)

func TestContext(t *testing.T) {
	dir := t.TempDir()
	body := "a = \"SHA256withRSA\"\nb = \"ECDHE-RSA-AES256-GCM-SHA384\"\nc = \"TLS_RSA_WITH_AES_128_CBC_SHA\"\n"
	if err := os.WriteFile(filepath.Join(dir, "x.py"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, _, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := map[int]rules.Severity{}
	for _, f := range findings {
		if f.RuleID == "QS-RSA" {
			got[f.Line] = f.Severity
		}
	}
	want := map[int]rules.Severity{1: rules.High, 2: rules.High, 3: rules.Critical}
	for line, severity := range want {
		if got[line] != severity {
			t.Errorf("line %d: %s, want %s", line, got[line], severity)
		}
	}
}
