package engine

import "testing"

func TestIsProse(t *testing.T) {
	t.Setenv("QSHIELD_PROSE", "")
	if !isProse("lib/i18n", true) || isProse("lib/i18n", false) || isProse("lib/crypto", true) {
		t.Error("wrong prose detection")
	}
	t.Setenv("QSHIELD_PROSE", "1")
	if isProse("lib/i18n", true) {
		t.Error("QSHIELD_PROSE=1 should include translations")
	}
}
