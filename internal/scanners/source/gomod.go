package source

import (
	"bufio"
	"fmt"
	"go/parser"
	gotoken "go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/lamin-16/q-shield/internal/engine"
	"github.com/lamin-16/q-shield/internal/rules"
)

// goMinor returns N for a go.mod version "1.N[.patch]", or -1.
func goMinor(version string) int {
	var major, minor int
	if n, _ := fmt.Sscanf(version, "%d.%d", &major, &minor); n != 2 || major != 1 {
		return -1
	}
	return minor
}

var moduleSkip = map[string]bool{"vendor": true, "node_modules": true, "testdata": true}

func isModuleRoot(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "go.mod"))
	return err == nil
}

// mainUsesHTTPS reports whether the module under dir builds a program
// (package main) and talks HTTPS (imports net/http or crypto/tls). Only then
// does the go line of go.mod decide the default TLS key exchange.
func mainUsesHTTPS(dir string) bool {
	isMain, https := false, false
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if p != dir && (moduleSkip[name] || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || isModuleRoot(p)) {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		tree, err := parser.ParseFile(gotoken.NewFileSet(), p, nil, parser.ImportsOnly)
		if err != nil {
			return nil
		}
		if tree.Name.Name == "main" {
			isMain = true
		}
		for _, imp := range tree.Imports {
			if ip, err := strconv.Unquote(imp.Path.Value); err == nil && (ip == "net/http" || ip == "crypto/tls") {
				https = true
			}
		}
		if isMain && https {
			return fs.SkipAll
		}
		return nil
	})
	return isMain && https
}

// scanGoMod flags a program whose go line is older than 1.24: Go's crypto/tls
// offers the post-quantum key exchange by default only from that version on.
func scanGoMod(file, rel string) ([]engine.Finding, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for line := 1; sc.Scan(); line++ {
		raw := sc.Text()
		rest, ok := strings.CutPrefix(strings.TrimSpace(raw), "go ")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			return nil, nil
		}
		minor := goMinor(fields[0])
		if minor < 0 || minor >= 24 || strings.Contains(raw, "qshield:ignore") || !mainUsesHTTPS(filepath.Dir(file)) {
			return nil, nil
		}
		a, ok := rules.Lookup("x25519")
		if !ok {
			return nil, nil
		}
		finding := engine.NewFinding(a, rel, line)
		finding.Match = "go " + fields[0] + ": crypto/tls offers no post-quantum key exchange by default (go 1.24+ does)"
		return []engine.Finding{finding}, nil
	}
	return nil, sc.Err()
}
