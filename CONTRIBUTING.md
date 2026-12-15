# Contributing

Run `make test` before every pull request. New behavior needs a test.

- Add or change an algorithm in `internal/rules/rules.go`.
- Add a scanner by implementing `engine.Scanner` (`Wants` and `ScanFile`) in `internal/scanners/`.
- Add an output format in `internal/report/` and register it in `cmd/qshield`.

Keep false positives low: a rule that cries wolf is worse than a missing rule.
