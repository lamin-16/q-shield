// Package source scans source and config files for algorithm names.
package source

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/lamin-16/q-shield/internal/engine"
	"github.com/lamin-16/q-shield/internal/rules"
)

var (
	token       = regexp.MustCompile(`[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)*`)
	separator   = regexp.MustCompile(`[-_]|(?i:with)`)
	postQuantum = regexp.MustCompile(`(?i)ml[-_]?kem|ml[-_]?dsa|slh[-_]?dsa|kyber|dilithium|sphincs|sntrup`)
	// authentication context: Java "SHA256withRSA" and TLS "ECDHE-RSA-..."
	signing = regexp.MustCompile(`(?i)(md5|sha\d*)with|(^|[-_])(ecdhe|dhe)[-_]`)
)

var extensions = set(".go .py .js .mjs .cjs .ts .tsx .jsx .java .kt .cs .rb .php .rs .c .h .cpp .swift .sol .sh .yaml .yml .json .toml .conf .tf .html .vue .svelte .mojo")

func set(words string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(words) {
		m[w] = true
	}
	return m
}

func match(word string) []rules.Algorithm {
	if postQuantum.MatchString(word) {
		return nil
	}
	if a, ok := rules.Lookup(word); ok {
		return []rules.Algorithm{a}
	}
	authenticated := signing.MatchString(word)
	var found []rules.Algorithm
	for _, part := range separator.Split(word, -1) {
		if a, ok := rules.Lookup(part); ok {
			if authenticated {
				a = a.AsSignature()
			}
			found = append(found, a)
		}
	}
	return found
}

// Scanner implements engine.Scanner.
type Scanner struct{}

func (Scanner) Wants(name string) bool {
	return extensions[strings.ToLower(filepath.Ext(name))] || name == "sshd_config" || name == "ssh_config"
}

// ScanFile reads one file. A "qshield:ignore" mark silences its own line and
// "qshield:ignore-next-line" also silences the line below it.
func (Scanner) ScanFile(path, rel string) ([]engine.Finding, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var findings []engine.Finding
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 2<<20)
	suppressNext := false
	for line := 1; sc.Scan(); line++ {
		text := sc.Text()
		skip := suppressNext || strings.Contains(text, "qshield:ignore")
		suppressNext = strings.Contains(text, "qshield:ignore-next-line")
		if skip {
			continue
		}
		seen := map[string]bool{}
		for _, word := range token.FindAllString(text, -1) {
			for _, a := range match(word) {
				if !seen[a.ID] {
					seen[a.ID] = true
					finding := engine.NewFinding(a, rel, line)
					finding.Match = word
					findings = append(findings, finding)
				}
			}
		}
	}
	return findings, sc.Err()
}

// Scan runs only the source scanner on root.
func Scan(root string) ([]engine.Finding, int, error) {
	return engine.Run(root, Scanner{})
}
