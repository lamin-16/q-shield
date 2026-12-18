package source

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lamin-16/q-shield/internal/rules"
)

func TestGoParser(t *testing.T) {
	src := `package main

import (
	"crypto/md5"
	"crypto/rsa"
	"crypto/sha1" // qshield:ignore checksum
)

// rsa and md5 in a comment must not count: crypto/ecdsa
const note = "sha1 md5 in a string"

func f(k *rsa.PrivateKey, h []byte) {
	_, _ = rsa.SignPKCS1v15(nil, k, 0, h)
	_ = md5.Sum(h)
}
`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, _, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 || findings[0].RuleID != "QS-MD5" || findings[0].Line != 4 {
		t.Fatalf("unexpected findings: %+v", findings)
	}
	if findings[1].RuleID != "QS-RSA" || findings[1].Severity != rules.High || !strings.Contains(findings[1].Match, "sign and verify") {
		t.Fatalf("rsa should be rated as a signature: %+v", findings[1])
	}
}
