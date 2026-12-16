package engine

import (
	"fmt"
	"strconv"
	"strings"
)

// Group is one algorithm in one file, with every line it appears on.
type Group struct {
	Finding Finding // first occurrence
	Lines   []int
}

// GroupByFile collapses repeated hits of one algorithm in one file.
func GroupByFile(findings []Finding) []Group {
	var groups []Group
	at := map[string]int{}
	for _, f := range findings {
		key := f.RuleID + "\x00" + f.File
		if i, ok := at[key]; ok {
			groups[i].Lines = append(groups[i].Lines, f.Line)
			continue
		}
		at[key] = len(groups)
		groups = append(groups, Group{f, []int{f.Line}})
	}
	return groups
}

// Where renders "file:line" or "file ×N (lines 1, 2, 3)".
func (g Group) Where() string {
	file := g.Finding.File
	if len(g.Lines) == 1 {
		return fmt.Sprintf("%s:%d", file, g.Lines[0])
	}
	shown, more := g.Lines, ""
	if len(shown) > 5 {
		more = fmt.Sprintf(", +%d more", len(shown)-5)
		shown = shown[:5]
	}
	nums := make([]string, len(shown))
	for i, n := range shown {
		nums[i] = strconv.Itoa(n)
	}
	return fmt.Sprintf("%s ×%d (lines %s%s)", file, len(g.Lines), strings.Join(nums, ", "), more)
}
