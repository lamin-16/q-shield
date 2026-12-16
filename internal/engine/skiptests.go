package engine

import (
	"os"
	"path"
	"strings"
)

var testDirs = map[string]bool{
	"test": true, "tests": true, "__tests__": true, "spec": true,
	"specs": true, "e2e": true, "__mocks__": true,
}

var testFiles = []string{"*_test.go", "*.test.*", "*.spec.*", "test_*.py", "*_test.py", "test-*", "*-test.*"}

// isTest reports test code, which is skipped unless QSHIELD_TESTS=1.
func isTest(rel string, isDir bool) bool {
	if os.Getenv("QSHIELD_TESTS") == "1" {
		return false
	}
	base := path.Base(rel)
	if isDir {
		return testDirs[strings.ToLower(base)]
	}
	for _, p := range testFiles {
		if ok, _ := path.Match(p, base); ok {
			return true
		}
	}
	return false
}
