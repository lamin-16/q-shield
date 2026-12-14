// Package source scans source and config files for algorithm names.
package source

import (
	"bufio"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/lamin-16/q-shield/internal/engine"
	"github.com/lamin-16/q-shield/internal/rules"
)

const maxSize = 1 << 20

var (
	token       = regexp.MustCompile(`[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)*`)
	separator   = regexp.MustCompile(`[-_]|(?i:with)`)
	postQuantum = regexp.MustCompile(`(?i)ml[-_]?kem|ml[-_]?dsa|slh[-_]?dsa|kyber|dilithium|sphincs|sntrup`)
)

var extensions = set(".go .py .js .mjs .ts .tsx .jsx .java .kt .cs .rb .php .rs .c .h .cpp .swift .sol .sh .yaml .yml .json .toml .conf .tf")

var skipDirs = set(".git node_modules vendor dist build bin target .venv __pycache__")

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
	var found []rules.Algorithm
	for _, part := range separator.Split(word, -1) {
		if a, ok := rules.Lookup(part); ok {
			found = append(found, a)
		}
	}
	return found
}

func scanFile(path, name string) ([]engine.Finding, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var findings []engine.Finding
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 2*maxSize)
	for line := 1; sc.Scan(); line++ {
		seen := map[string]bool{}
		for _, word := range token.FindAllString(sc.Text(), -1) {
			for _, a := range match(word) {
				if !seen[a.ID] {
					seen[a.ID] = true
					finding := engine.NewFinding(a, name, line)
					finding.Match = word
					findings = append(findings, finding)
				}
			}
		}
	}
	return findings, sc.Err()
}

// Scan walks root and returns the findings and the number of files scanned.
func Scan(root string) ([]engine.Finding, int, error) {
	findings := []engine.Finding{}
	files := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && skipDirs[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		name := d.Name()
		wanted := extensions[strings.ToLower(filepath.Ext(name))] || name == "sshd_config" || name == "ssh_config"
		if !d.Type().IsRegular() || !wanted {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Size() > maxSize {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil || rel == "." {
			rel = name
		}
		files++
		found, err := scanFile(path, filepath.ToSlash(rel))
		findings = append(findings, found...)
		return err
	})
	return findings, files, err
}
