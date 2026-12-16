package engine

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const ignoreFile = ".qshieldignore"

// readPatterns reads one pattern file; a missing file is not an error.
func readPatterns(file string) ([]string, error) {
	data, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var patterns []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, err := path.Match(line, ""); err != nil {
			return nil, fmt.Errorf("%s: bad pattern %q: %w", file, line, err)
		}
		patterns = append(patterns, line)
	}
	return patterns, nil
}

// loadIgnore reads root's .qshieldignore and, if set, the file named by
// QSHIELD_IGNORE_FILE, which lives outside the scanned project.
func loadIgnore(root string) ([]string, error) {
	var patterns []string
	if info, err := os.Stat(root); err == nil && info.IsDir() {
		p, err := readPatterns(filepath.Join(root, ignoreFile))
		if err != nil {
			return nil, err
		}
		patterns = p
	}
	if extra := os.Getenv("QSHIELD_IGNORE_FILE"); extra != "" {
		if _, err := os.Stat(extra); err != nil {
			return nil, err
		}
		p, err := readPatterns(extra)
		if err != nil {
			return nil, err
		}
		patterns = append(patterns, p...)
	}
	return patterns, nil
}

// ignored reports whether rel matches. "dir/" skips a directory; other
// patterns are globs matched against the path or the file name.
func ignored(patterns []string, rel string, isDir bool) bool {
	for _, p := range patterns {
		if dir, ok := strings.CutSuffix(p, "/"); ok {
			if isDir && rel == dir {
				return true
			}
			continue
		}
		full, _ := path.Match(p, rel)
		base, _ := path.Match(p, path.Base(rel))
		if full || base {
			return true
		}
	}
	return false
}
