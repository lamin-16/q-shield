package engine

import (
	"testing"

	"github.com/lamin-16/q-shield/internal/rules"
)

func TestGroupByFile(t *testing.T) {
	a, ok := rules.Lookup("md5")
	if !ok {
		t.Fatal("no md5 rule")
	}
	var all []Finding
	for _, line := range []int{4, 9, 12} {
		all = append(all, NewFinding(a, "a.js", line))
	}
	all = append(all, NewFinding(a, "b.js", 1))
	groups := GroupByFile(all)
	if len(groups) != 2 || groups[0].Where() != "a.js ×3 (lines 4, 9, 12)" || groups[1].Where() != "b.js:1" {
		t.Fatalf("unexpected groups: %+v", groups)
	}
}
