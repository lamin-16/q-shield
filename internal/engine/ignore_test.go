package engine

import "testing"

func TestIgnored(t *testing.T) {
	patterns := []string{"testdata/", "*_test.go", "internal/report/cbom.go"}
	cases := []struct {
		rel   string
		isDir bool
		want  bool
	}{
		{"testdata", true, true},
		{"testdata", false, false},
		{"cmd/qshield/main_test.go", false, true},
		{"internal/report/cbom.go", false, true},
		{"internal/report/json.go", false, false},
	}
	for _, c := range cases {
		if got := ignored(patterns, c.rel, c.isDir); got != c.want {
			t.Errorf("ignored(%q) = %v, want %v", c.rel, got, c.want)
		}
	}
}
