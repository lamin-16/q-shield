package source

import "testing"

func TestScan(t *testing.T) {
	for dir, want := range map[string][2]int{"vulnerable": {8, 3}, "safe": {0, 1}} {
		findings, files, err := Scan("../../../testdata/" + dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) != want[0] || files != want[1] {
			t.Errorf("%s: %d findings in %d files: %+v", dir, len(findings), files, findings)
		}
	}
}
