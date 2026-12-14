package jwt

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"github.com/lamin-16/q-shield/internal/engine"
)

func TestScan(t *testing.T) {
	enc := base64.RawURLEncoding.EncodeToString
	data := ""
	for _, alg := range []string{"RS256", "HS256"} {
		data += enc([]byte(`{"alg":"`+alg+`"}`)) + "." + enc([]byte(`{}`)) + ".sig\n"
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, _, err := engine.Run(dir, Scanner{})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].RuleID != "QS-RSA" {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}
