package engine

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExternalIgnore(t *testing.T) {
	dir := t.TempDir()
	ext := filepath.Join(t.TempDir(), "rules.txt")
	if err := os.WriteFile(ext, []byte("# detectors\nsrc/core/*.ts\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("QSHIELD_IGNORE_FILE", ext)
	patterns, err := loadIgnore(dir)
	if err != nil || len(patterns) != 1 || patterns[0] != "src/core/*.ts" {
		t.Fatalf("patterns %v, err %v", patterns, err)
	}
	t.Setenv("QSHIELD_IGNORE_FILE", filepath.Join(dir, "missing.txt"))
	if _, err := loadIgnore(dir); err == nil {
		t.Fatal("a missing ignore file must be an error")
	}
}
