package engine

import "testing"

func TestIsTest(t *testing.T) {
	t.Setenv("QSHIELD_TESTS", "")
	cases := []struct {
		rel   string
		isDir bool
		want  bool
	}{
		{"tests", true, true},
		{"src/__tests__", true, true},
		{"lib/md5.test.ts", false, true},
		{"test_util.py", false, true},
		{"scripts/test-tls-checker.mjs", false, true},
		{"load-test.js", false, true},
		{"latest-news.ts", false, false},
		{"main.go", false, false},
		{"testdata", true, false},
	}
	for _, c := range cases {
		if got := isTest(c.rel, c.isDir); got != c.want {
			t.Errorf("isTest(%q) = %v, want %v", c.rel, got, c.want)
		}
	}
	t.Setenv("QSHIELD_TESTS", "1")
	if isTest("tests", true) {
		t.Error("QSHIELD_TESTS=1 should include tests")
	}
}
