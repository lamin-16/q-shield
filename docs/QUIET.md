# Keeping Q-Shield quiet

Q-Shield reads names, not intent, so a word in a string, a translation or a hash tool counts like real use. What it already ignores, and what you can add:

1. Comment-only lines are skipped, because a comment mentions an algorithm without using it.
2. Test code is skipped by default (`tests/`, `*_test.go`, `*.test.*`, `*.spec.*`, `test-*`, `*-test.*`). Set `QSHIELD_TESTS=1` to include it.
3. Translation folders (`i18n/`, `l10n/`, `locales/`, `locale/`, `translations/`) are skipped. Set `QSHIELD_PROSE=1` to include them.
4. Add paths to `.qshieldignore` in the scanned folder, one glob per line. A trailing `/` skips a directory.
5. To silence a project without touching it, keep the patterns in a file elsewhere and run `QSHIELD_IGNORE_FILE=~/ignore/project.txt qshield scan <path>`. A wrong path is an error, never a silent no-op.
6. Mark a deliberate use with a comment: `qshield:ignore` on the same line, or `qshield:ignore-next-line` above it. Say why, for example `// qshield:ignore md5 checksum, not security`.
7. Repeated hits in one file are collapsed in the table and the roadmap. JSON, SARIF and CBOM keep every occurrence.

Skipped paths are counted on stderr, and inline marks stay visible in code review.

## Go files

Go files are read with the Go parser: only imports and calls count, so comments and strings never trigger a finding. RSA is rated as a signature when a file only signs and verifies.

## Go modules

A program (a main package that imports net/http or crypto/tls) whose go.mod says go older than 1.24 is flagged at the go line, because Go only offers the post-quantum key exchange by default from 1.24. Libraries are not flagged: the main module decides. Raise the line after testing, or write `// qshield:ignore` after it if you disable the exchange on purpose.
