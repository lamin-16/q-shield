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

// Handshake is what the TLS handshakes with one host reveal.
type Handshake struct {
	Address, Version, Suite, Kex, CertKey string
	PostQuantum                           bool // negotiated by default
	PQSupported                           bool // negotiated, or completes when only the hybrid group is offered
	Findings                              []engine.Finding
}

func dial(address string, timeout time.Duration, curves []tls.CurveID) (tls.ConnectionState, error) {
	// Verification is off on purpose: we only inspect and send no data.
	cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, CurvePreferences: curves}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", address, cfg)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	return conn.ConnectionState(), nil
}

// Inspect reports key exchange, cipher and certificate. When the server does
// not pick the post-quantum group, a second handshake offers it alone to tell
// "not supported" from "supported but not preferred".
func Inspect(address string, timeout time.Duration) (Handshake, error) {
	if _, _, err := net.SplitHostPort(address); err != nil {
		address = net.JoinHostPort(address, "443")
	}
	st, err := dial(address, timeout, nil)
	if err != nil {
		return Handshake{}, err
	}
	h := Handshake{
		Address: address,
		Version: tls.VersionName(st.Version),
		Suite:   tls.CipherSuiteName(st.CipherSuite),
		Kex:     st.CurveID.String(),
	}
	h.PostQuantum = strings.Contains(h.Kex, "MLKEM")
	h.PQSupported = h.PostQuantum
	suffix := ""
	if !h.PostQuantum {
		if alone, err := dial(address, timeout, []tls.CurveID{tls.X25519MLKEM768}); err == nil {
			h.PQSupported = strings.Contains(alone.CurveID.String(), "MLKEM")
		}
		if h.PQSupported {
			suffix = " (post-quantum supported, not preferred)"
		}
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
	case h.PostQuantum:
	case st.CurveID == tls.X25519:
		add("x25519", "key exchange "+h.Kex+suffix, 0)
	case st.CurveID != 0:
		add("ecdh", "key exchange "+h.Kex+suffix, 0)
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
