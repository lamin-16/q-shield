# Keeping Q-Shield quiet

Q-Shield reads names, not intent, so a word in a comment, a translation or a hash tool counts like real use. Four ways to cut the noise:

1. Test code is skipped by default (`tests/`, `*_test.go`, `*.test.*`, `*.spec.*`). Set `QSHIELD_TESTS=1` to include it.
2. Add paths to `.qshieldignore` in the scanned folder, one glob per line. A trailing `/` skips a directory.
3. Mark a deliberate use with a comment: `qshield:ignore` on the same line, or `qshield:ignore-next-line` above it. Say why, for example `// qshield:ignore md5 checksum, not security`.
4. Repeated hits in one file are collapsed in the table and the roadmap. JSON, SARIF and CBOM keep every occurrence.

Skipped paths are counted on stderr, and inline marks stay visible in code review.
