# Post-quantum web index

Updated 2026-12-21 UTC. 38 of 43 hosts negotiated a post-quantum key exchange (88%).

| | Host | Key exchange | TLS | Certificate |
|---|---|---|---|---|
| ✅ | akamai.com | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | anthropic.com | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | apple.com | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | bbc.com | X25519MLKEM768 | TLS 1.3 | RSA-2048 |
| ✅ | cloudflare.com | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | debian.org | X25519MLKEM768 | TLS 1.3 | RSA-2048 |
| ✅ | digitalocean.com | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | docker.com | X25519MLKEM768 | TLS 1.3 | RSA-2048 |
| ✅ | dropbox.com | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | facebook.com | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | fastly.com | X25519MLKEM768 | TLS 1.3 | RSA-2048 |
| ✅ | gitlab.com | X25519MLKEM768 | TLS 1.3 | RSA-2048 |
| ✅ | go.dev | X25519MLKEM768 | TLS 1.3 | RSA-2048 |
| ✅ | google.com | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | ibm.com | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | instagram.com | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | linkedin.com | X25519MLKEM768 | TLS 1.3 | RSA-2048 |
| ✅ | microsoft.com | X25519MLKEM768 | TLS 1.3 | RSA-2048 |
| ✅ | mozilla.org | X25519MLKEM768 | TLS 1.3 | RSA-2048 |
| ✅ | netlify.com | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | nist.gov | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | nodejs.org | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | npmjs.com | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | openai.com | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | paypal.com | X25519MLKEM768 | TLS 1.3 | RSA-2048 |
| ✅ | proton.me | X25519MLKEM768 | TLS 1.3 | RSA-4096 |
| ✅ | python.org | X25519MLKEM768 | TLS 1.3 | RSA-2048 |
| ✅ | reddit.com | X25519MLKEM768 | TLS 1.3 | RSA-2048 |
| ✅ | rust-lang.org | X25519MLKEM768 | TLS 1.3 | RSA-2048 |
| ✅ | signal.org | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | slack.com | X25519MLKEM768 | TLS 1.3 | RSA-2048 |
| ✅ | telegram.org | X25519MLKEM768 | TLS 1.3 | RSA-2048 |
| ✅ | vercel.com | X25519MLKEM768 | TLS 1.3 | RSA-2048 |
| ✅ | whatsapp.com | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | wikipedia.org | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | x.com | X25519MLKEM768 | TLS 1.3 | RSA-2048 |
| ✅ | youtube.com | X25519MLKEM768 | TLS 1.3 | ECDSA P-256 |
| ✅ | zoom.us | X25519MLKEM768 | TLS 1.3 | RSA-2048 |
| ⚠️ | amazon.com | CurveP384 | TLS 1.3 | RSA-2048 |
| ⚠️ | github.com | X25519 | TLS 1.3 | ECDSA P-256 |
| ⚠️ | kernel.org | CurveP384 | TLS 1.3 | ECDSA P-256 |
| ⚠️ | netflix.com | X25519 | TLS 1.3 | ECDSA P-256 |
| ⚠️ | stripe.com | CurveP384 | TLS 1.3 | ECDSA P-256 |

Method: one handshake per host from one network location, using the default Go TLS client options. Key exchange is what protects recorded traffic, so it is the score; certificates are listed but not scored. A host can negotiate differently for other clients or regions.
