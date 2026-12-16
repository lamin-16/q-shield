# Keeping Q-Shield quiet

Q-Shield reads names, not intent, so a word in a string, a translation or a hash tool counts like real use. What it already ignores, and what you can add:

1. Comment-only lines are skipped, because a comment mentions an algorithm without using it.
2. Test code is skipped by default (`tests/`, `*_test.go`, `*.test.*`, `*.spec.*`, `test-*`, `*-test.*`). Set `QSHIELD_TESTS=1` to include it.
3. Add paths to `.qshieldignore` in the scanned folder, one glob per line. A trailing `/` skips a directory.
4. Mark a deliberate use with a comment: `qshield:ignore` on the same line, or `qshield:ignore-next-line` above it. Say why, for example `// qshield:ignore md5 checksum, not security`.
5. Repeated hits in one file are collapsed in the table and the roadmap. JSON, SARIF and CBOM keep every occurrence.

Skipped paths are counted on stderr, and inline marks stay visible in code review.
