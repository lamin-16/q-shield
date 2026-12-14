package main

import (
	"fmt"
	"io"
	"os"

	"github.com/lamin-16/q-shield/internal/engine"
	"github.com/lamin-16/q-shield/internal/roadmap"
	"github.com/lamin-16/q-shield/internal/scanners/certs"
	"github.com/lamin-16/q-shield/internal/scanners/jwt"
	"github.com/lamin-16/q-shield/internal/scanners/source"
)

func plan(path string, out io.Writer) int {
	findings, _, err := engine.Run(path, source.Scanner{}, certs.Scanner{}, jwt.Scanner{})
	if err == nil {
		err = roadmap.Write(out, findings)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	return 0
}
