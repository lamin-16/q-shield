// Package jwt finds JSON Web Tokens and reads their header algorithm.
package jwt

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/lamin-16/q-shield/internal/engine"
	"github.com/lamin-16/q-shield/internal/rules"
)

var token = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)

// Scanner implements engine.Scanner.
type Scanner struct{}

func (Scanner) Wants(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".go", ".py", ".js", ".ts", ".java", ".json", ".yaml", ".yml", ".txt", ".log", ".env", ".sh", ".http":
		return true
	}
	return strings.HasPrefix(name, ".env")
}

func (Scanner) ScanFile(path, rel string) ([]engine.Finding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var findings []engine.Finding
	for i, line := range strings.Split(string(data), "\n") {
		for _, t := range token.FindAllString(line, -1) {
			alg := headerAlg(t)
			a, ok := rules.Lookup(family(alg))
			if !ok {
				continue
			}
			f := engine.NewFinding(a, rel, i+1)
			f.Match = "JWT alg=" + alg // never print the token itself
			findings = append(findings, f)
		}
	}
	return findings, nil
}

func family(alg string) string {
	switch {
	case strings.HasPrefix(alg, "RSA"):
		return "rsa"
	case strings.HasPrefix(alg, "ECDH"):
		return "ecdh"
	}
	return alg
}

func headerAlg(t string) string {
	head, _, _ := strings.Cut(t, ".")
	raw, err := base64.RawURLEncoding.DecodeString(head)
	if err != nil {
		return ""
	}
	var h struct {
		Alg string `json:"alg"`
	}
	if json.Unmarshal(raw, &h) != nil {
		return ""
	}
	return h.Alg
}
