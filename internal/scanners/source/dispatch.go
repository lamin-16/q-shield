package source

import (
	"path/filepath"
	"strings"

	"github.com/lamin-16/q-shield/internal/engine"
)

// ScanFile routes go.mod to the module check, Go files to the parser and
// everything else to the text scanner.
func (s Scanner) ScanFile(file, rel string) ([]engine.Finding, error) {
	switch {
	case filepath.Base(file) == "go.mod":
		return scanGoMod(file, rel)
	case strings.HasSuffix(file, ".go"):
		return s.scanGo(file, rel)
	}
	return s.scanText(file, rel)
}
