package main

import (
	"bytes"
	"testing"
)

func TestGate(t *testing.T) {
	cases := []struct {
		args []string
		want int
	}{
		{[]string{"scan", "--fail-on=critical", "../../testdata/vulnerable"}, 1},
		{[]string{"scan", "--fail-on=critical", "../../testdata/safe"}, 0},
		{[]string{"scan", "--fail-on=nope", "../../testdata/safe"}, 2},
	}
	for _, c := range cases {
		var out bytes.Buffer
		if got := run(c.args, &out); got != c.want {
			t.Errorf("%v: exit %d, want %d", c.args, got, c.want)
		}
	}
}
