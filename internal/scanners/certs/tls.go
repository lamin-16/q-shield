package certs

import (
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/lamin-16/q-shield/internal/engine"
	"github.com/lamin-16/q-shield/internal/rules"
)

// ProbeTLS does one handshake and reports key exchange, cipher and certificate.
func ProbeTLS(address string, timeout time.Duration) ([]engine.Finding, string, error) {
	if _, _, err := net.SplitHostPort(address); err != nil {
		address = net.JoinHostPort(address, "443")
	}
	// Verification is off on purpose: we only inspect and send no data.
	cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", address, cfg)
	if err != nil {
		return nil, "", err
	}
	defer conn.Close()
	st := conn.ConnectionState()

	findings := []engine.Finding{}
	seen := map[string]bool{}
	add := func(id, note string, _ int) {
		a, ok := rules.Lookup(id)
		a = role(a, note)
		if ok && !seen[a.ID] {
			seen[a.ID] = true
			f := engine.NewFinding(a, address, 0)
			f.Match = note
			findings = append(findings, f)
		}
	}

	kex := st.CurveID.String()
	switch {
	case strings.Contains(kex, "MLKEM"): // post-quantum hybrid
	case st.CurveID == tls.X25519:
		add("x25519", "key exchange "+kex, 0)
	case st.CurveID != 0:
		add("ecdh", "key exchange "+kex, 0)
	default:
		kex = "static RSA"
		add("rsa", "key exchange "+kex, 0)
	}
	suite := tls.CipherSuiteName(st.CipherSuite)
	if strings.Contains(suite, "AES_128") {
		add("aes128", suite, 0)
	}
	if len(st.PeerCertificates) > 0 {
		scanCert(st.PeerCertificates[0], 0, add)
	}
	summary := fmt.Sprintf("%s: %s, %s, key exchange %s", address, tls.VersionName(st.Version), suite, kex)
	return findings, summary, nil
}
