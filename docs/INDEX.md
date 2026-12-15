# Post-quantum web index

Updated 2026-12-15 UTC. 23 of 43 hosts negotiated a post-quantum key exchange (53%).

| | Host | Key exchange | TLS | Certificate |
|---|---|---|---|---|
| ✅ | akamai.com | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | apple.com | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | bbc.com | X25519MLKEM768 | TLS 1.3 | RSA-2048 |
| ✅ | cloudflare.com | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | debian.org | X25519MLKEM768 | TLS 1.3 | RSA-2048 |
| ✅ | digitalocean.com | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | facebook.com | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | fastly.com | X25519MLKEM768 | TLS 1.3 | RSA-2048 |
| ✅ | gitlab.com | X25519MLKEM768 | TLS 1.3 | RSA-2048 |
| ✅ | google.com | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | ibm.com | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | instagram.com | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | linkedin.com | X25519MLKEM768 | TLS 1.3 | RSA-2048 |
| ✅ | microsoft.com | X25519MLKEM768 | TLS 1.3 | RSA-2048 |
| ✅ | nist.gov | X25519MLKEM768 | TLS 1.3 | ECDSA P-384 |
| ✅ | proton.me | X25519MLKEM768 | TLS 1.3 | RSA-4096 |
| ✅ | reddit.com | X25519MLKEM768 | TLS 1.3 | RSA-2048 |
| ✅ | signal.org | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | telegram.org | X25519MLKEM768 | TLS 1.3 | RSA-2048 |
| ✅ | whatsapp.com | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | wikipedia.org | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | x.com | X25519MLKEM768 | TLS 1.3 | RSA-2048 |
| ✅ | youtube.com | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ⚠️ | amazon.com | CurveP384 | TLS 1.3 | RSA-2048 |
| ⚠️ | github.com | X25519 | TLS 1.3 | ECDSA P-256 |
| ⚠️ | kernel.org | CurveP384 | TLS 1.3 | ECDSA P-256 |
| ⚠️ | netflix.com | X25519 | TLS 1.3 | ECDSA P-256 |
| ❌ | anthropic.com | unreachable: context deadline exceeded | | |
| ❌ | docker.com | unreachable: i/o timeout | | |
| ❌ | dropbox.com | unreachable: i/o timeout | | |
| ❌ | go.dev | unreachable: i/o timeout | | |
| ❌ | mozilla.org | unreachable: context deadline exceeded | | |
| ❌ | netlify.com | unreachable: i/o timeout | | |
| ❌ | nodejs.org | unreachable: i/o timeout | | |
| ❌ | npmjs.com | unreachable: i/o timeout | | |
| ❌ | openai.com | unreachable: context deadline exceeded | | |
| ❌ | paypal.com | unreachable: i/o timeout | | |
| ❌ | python.org | unreachable: i/o timeout | | |
| ❌ | rust-lang.org | unreachable: i/o timeout | | |
| ❌ | slack.com | unreachable: i/o timeout | | |
| ❌ | stripe.com | unreachable: i/o timeout | | |
| ❌ | vercel.com | unreachable: i/o timeout | | |
| ❌ | zoom.us | unreachable: i/o timeout | | |

Method: one handshake per host from one network location, using the default Go TLS client options. Key exchange is what protects recorded traffic, so it is the score; certificates are listed but not scored. A host can negotiate differently for other clients or regions.
