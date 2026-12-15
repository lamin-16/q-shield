package main

import "github.com/lamin-16/q-shield/internal/report"

func init() { formats["--badge"] = report.WriteBadge }
