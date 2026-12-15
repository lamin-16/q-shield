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

// Handshake is what one TLS handshake reveals.
type Handshake struct {
	Address, Version, Suite, Kex, CertKey string
	PostQuantum                           bool
	Findings                              []engine.Finding
}

// Inspect does one handshake and reports key exchange, cipher and certificate.
func Inspect(address string, timeout time.Duration) (Handshake, error) {
	if _, _, err := net.SplitHostPort(address); err != nil {
		address = net.JoinHostPort(address, "443")
	}
	// Verification is off on purpose: we only inspect and send no data.
	cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", address, cfg)
	if err != nil {
		return Handshake{}, err
	}
	defer conn.Close()
	st := conn.ConnectionState()

	h := Handshake{
		Address: address,
		Version: tls.VersionName(st.Version),
		Suite:   tls.CipherSuiteName(st.CipherSuite),
		Kex:     st.CurveID.String(),
	}
	seen := map[string]bool{}
	add := func(id, note string, _ int) {
		a, ok := rules.Lookup(id)
		a = role(a, note)
		if ok && !seen[a.ID] {
			seen[a.ID] = true
			f := engine.NewFinding(a, address, 0)
			f.Match = note
			h.Findings = append(h.Findings, f)
		}
	}
	switch {
	case strings.Contains(h.Kex, "MLKEM"):
		h.PostQuantum = true
	case st.CurveID == tls.X25519:
		add("x25519", "key exchange "+h.Kex, 0)
	case st.CurveID != 0:
		add("ecdh", "key exchange "+h.Kex, 0)
	default:
		h.Kex = "static RSA"
		add("rsa", "key exchange "+h.Kex, 0)
	}
	if strings.Contains(h.Suite, "AES_128") {
		add("aes128", h.Suite, 0)
	}
	if len(st.PeerCertificates) > 0 {
		leaf := st.PeerCertificates[0]
		_, h.CertKey = keyInfo(leaf.PublicKey)
		scanCert(leaf, 0, add)
	}
	return h, nil
}

// ProbeTLS returns the findings and a one-line summary of a handshake.
func ProbeTLS(address string, timeout time.Duration) ([]engine.Finding, string, error) {
	h, err := Inspect(address, timeout)
	if err != nil {
		return nil, "", err
	}
	return h.Findings, fmt.Sprintf("%s: %s, %s, key exchange %s", h.Address, h.Version, h.Suite, h.Kex), nil
}
