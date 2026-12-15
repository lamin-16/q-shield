package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/lamin-16/q-shield/internal/webindex"
)

func index(file string, out io.Writer) int {
	data, err := os.ReadFile(file)
	if err == nil {
		var hosts []string
		for _, line := range strings.Split(string(data), "\n") {
			if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
				hosts = append(hosts, line)
			}
		}
		err = webindex.WriteMarkdown(out, webindex.Run(hosts, 8, 10*time.Second), time.Now().UTC())
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	return 0
}
