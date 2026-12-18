<p align="center"><img src="docs/assets/banner.svg" alt="Q-Shield" width="100%"></p>
<p align="center"><img src="docs/assets/hero.png" alt="Q-Shield in black and gold" width="420"></p>
<p align="center">
<img src="https://github.com/lamin-16/q-shield/actions/workflows/ci.yml/badge.svg" alt="CI">
<img src="docs/assets/badge.svg" alt="PQC readiness">
<img src="https://img.shields.io/badge/license-Apache--2.0-d4af37" alt="Apache 2.0">
<img src="https://img.shields.io/badge/Go-1.25%2B-00ADD8" alt="Go 1.25+">
<img src="https://img.shields.io/badge/NIST-FIPS%20203%20%7C%20204%20%7C%20205-8A2BE2" alt="NIST PQC">
<img src="https://img.shields.io/badge/status-beta-ffa62b" alt="beta">
</p>

<h3 align="center">Find the cryptography a quantum computer will break, before today's recorded traffic is decrypted tomorrow.</h3>

## 🗺️ Quantum threat map

Drawn by Q-Shield itself from the sample files in `testdata/`:

![Threat map](docs/assets/threat-map.svg)

## ⚡ Quick start

```bash
make build                                  # or: go install github.com/lamin-16/q-shield/cmd/qshield@latest
./bin/qshield scan .                       # code, certificates, SSH keys, JWT
./bin/qshield scan --fail-on=high .        # exit 1 on high or critical (CI gate)
./bin/qshield scan --map . > map.svg       # animated threat map
./bin/qshield scan --badge . > badge.svg   # readiness badge for your README
./bin/qshield scan --html . > report.html  # also --json --sarif --cbom
./bin/qshield tls cloudflare.com           # live key exchange and certificate
./bin/qshield roadmap .                    # prioritized migration plan
./bin/qshield index sites.txt              # probe many hosts at once
```

## 🌐 Post-quantum web index

Every Monday a workflow probes the hosts in `sites.txt` and rewrites [docs/INDEX.md](docs/INDEX.md): who negotiates a post-quantum key exchange today. Want a site added? Open a pull request on `sites.txt`.

## 🧭 Architecture map

```mermaid
flowchart LR
  A[Source code] --> E((Engine))
  B[Certificates and SSH] --> E
  C[JWT] --> E
  D[Live TLS and web index] --> K
  E --> K((Rules))
  E --> R[JSON · SARIF · CBOM · HTML · Map · Badge]
  E --> P[Roadmap]
  R --> L[Quantum lab]
  classDef gold fill:#0b0b0f,stroke:#d4af37,color:#ffe89a,stroke-width:2px
  classDef hot fill:#3a0d14,stroke:#ff4d5e,color:#fff,stroke-width:2px
  class A,B,C,D,R,P,L gold
  class E,K hot
```

## ⏳ Migration timeline

```mermaid
timeline
  title The road to quantum safety
  Now : Remove MD5 and SHA-1
      : Build a crypto inventory (CBOM)
  Next : Hybrid X25519MLKEM768 key exchange
  After 2030 : NIST draft deprecates 112-bit public keys
  After 2035 : NIST draft disallows quantum-vulnerable algorithms
```

## ⚛️ Quantum lab

Bell state, simulated QRNG, Grover search and a toy Shor that factors 15 = 3 × 5, run by CI on every push.

```bash
pip install -r lab/requirements.txt
PYTHONPATH=lab python -m qlab
```

## 🤖 GitHub Action

```yaml
- uses: actions/checkout@v6
- uses: lamin-16/q-shield@v0.17.0
  with:
    fail-on: high
    upload-sarif: true  # needs permissions: security-events: write
```

## 🔍 Honest limits

- Source detection is text based: expect false positives and misses.  See [docs/QUIET.md](docs/QUIET.md).
- The score is a heuristic, not a certification. No findings does not mean quantum safe.
- The web index measures key exchange from one location; certificates are listed, not scored.
- The lab uses toy sizes. It does not show that RSA-2048 is breakable today.

## 📜 License

Apache-2.0. See `LICENSE`.
