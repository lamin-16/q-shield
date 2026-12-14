package main

import (
	"bytes"
	"testing"
)

func TestCheck(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"check", "RS256"}, &out); code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
}
