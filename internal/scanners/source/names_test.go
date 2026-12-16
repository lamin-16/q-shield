package source

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHeaderName(t *testing.T) {
	dir := t.TempDir()
	body := "const h = [\"Content-MD5\"]\nconst d = md5(x)\n"
	if err := os.WriteFile(filepath.Join(dir, "x.js"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, _, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].Line != 2 {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}
