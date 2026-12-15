# Security policy

Report vulnerabilities privately through GitHub: Security tab, "Report a vulnerability". Please do not open a public issue.

Q-Shield only reads local files and makes one TLS handshake per `qshield tls` call. It never uploads data, and it reports tokens and keys by type only, never by value.
