package engine

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// Scanner is implemented by every file scanner.
type Scanner interface {
	Wants(name string) bool
	ScanFile(path, rel string) ([]Finding, error)
}

const maxSize = 1 << 20

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, "dist": true,
	"build": true, "bin": true, "target": true, ".venv": true, "__pycache__": true,
}

// Run walks root and hands each file to every scanner that wants it.
func Run(root string, scanners ...Scanner) ([]Finding, int, error) {
	patterns, err := loadIgnore(root)
	if err != nil {
		return nil, 0, err
	}
	findings := []Finding{}
	files, skipped, tests, prose := 0, 0, 0, 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil || rel == "." {
			rel = d.Name()
		}
		rel = filepath.ToSlash(rel)
		if path != root {
			if ignored(patterns, rel, d.IsDir()) {
				skipped++
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if isProse(rel, d.IsDir()) {
				prose++
				return fs.SkipDir
			}
			if isTest(rel, d.IsDir()) {
				tests++
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
		}
		if d.IsDir() {
			if path != root && skipDirs[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Size() > maxSize {
			return nil
		}
		scanned := false
		for _, s := range scanners {
			if !s.Wants(d.Name()) {
				continue
			}
			scanned = true
			found, err := s.ScanFile(path, rel)
			if err != nil {
				return err
			}
			findings = append(findings, found...)
		}
		if scanned {
			files++
		}
		return nil
	})
	if skipped > 0 {
		fmt.Fprintf(os.Stderr, "qshield: %d paths skipped by ignore rules\n", skipped)
	}
	if tests > 0 {
		fmt.Fprintf(os.Stderr, "qshield: %d test paths skipped (QSHIELD_TESTS=1 includes them)\n", tests)
	}
	if prose > 0 {
		fmt.Fprintf(os.Stderr, "qshield: %d translation folders skipped (QSHIELD_PROSE=1 includes them)\n", prose)
	}
	return findings, files, err
}
