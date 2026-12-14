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

// loadIgnore reads the patterns from root's .qshieldignore, if there is one.
func loadIgnore(root string) ([]string, error) {
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return nil, nil // Run reports a missing root itself
	}
	data, err := os.ReadFile(filepath.Join(root, ignoreFile))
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
			return nil, fmt.Errorf("%s: bad pattern %q: %w", ignoreFile, line, err)
		}
		patterns = append(patterns, line)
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
