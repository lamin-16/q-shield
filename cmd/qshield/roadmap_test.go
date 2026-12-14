package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRoadmapCommand(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"roadmap", "../../testdata/vulnerable"}, &out); code != 0 || !strings.Contains(out.String(), "Phase 0") {
		t.Fatalf("code %d: %s", code, out.String())
	}
}
