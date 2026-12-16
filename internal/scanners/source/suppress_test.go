package source

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSuppress(t *testing.T) {
	dir := t.TempDir()
	body := "a = md5(x) // qshield:ignore checksum\n// qshield:ignore-next-line\nb = md5(y)\nc = md5(z)\n"
	if err := os.WriteFile(filepath.Join(dir, "x.js"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, _, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].Line != 4 {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}
