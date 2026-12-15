package report

import (
	"bytes"
	"strings"
	"testing"
)

func TestBadge(t *testing.T) {
	var out bytes.Buffer
	if err := WriteBadge(&out, "test", 0, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "A 100") {
		t.Fatal(out.String())
	}
}
