package engine

import (
	"io/fs"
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
	findings := []Finding{}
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
		rel, err := filepath.Rel(root, path)
		if err != nil || rel == "." {
			rel = d.Name()
		}
		scanned := false
		for _, s := range scanners {
			if !s.Wants(d.Name()) {
				continue
			}
			scanned = true
			found, err := s.ScanFile(path, filepath.ToSlash(rel))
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
	return findings, files, err
}
