package engine

import (
	"os"
	"path"
	"strings"
)

var proseDirs = map[string]bool{
	"i18n": true, "l10n": true, "locales": true, "locale": true, "translations": true,
}

// isProse reports translation folders: text for people, not crypto calls.
// Set QSHIELD_PROSE=1 to scan them anyway.
func isProse(rel string, isDir bool) bool {
	if !isDir || os.Getenv("QSHIELD_PROSE") == "1" {
		return false
	}
	return proseDirs[strings.ToLower(path.Base(rel))]
}
