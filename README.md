# Q-Shield Enterprise

Post-quantum readiness scanner and quantum simulation lab (beta).

    qshield scan [--json|--sarif|--cbom|--html] <path>
    qshield tls <host[:port]>
    qshield roadmap <path>

GitHub Actions: `uses: lamin-16/q-shield@v0.9.0`

Quantum lab: `pip install -r lab/requirements.txt`, then
`PYTHONPATH=lab python -m qlab --report report.json`

Limits: source detection is text based, so expect false positives and
misses. No findings does not mean quantum safe.
