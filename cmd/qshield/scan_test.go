package main

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestScanCommand(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"scan", "--json", "../../testdata/vulnerable"}, &out); code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if !json.Valid(out.Bytes()) {
		t.Fatalf("invalid JSON: %s", out.String())
	}
	if code := run([]string{"scan", "../../testdata/safe"}, &out); code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
}
