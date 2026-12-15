// Package certs scans X.509 certificates, PEM keys and SSH keys.
package certs

import (
	"bytes"
	"crypto"
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/lamin-16/q-shield/internal/engine"
	"github.com/lamin-16/q-shield/internal/rules"
)

type addFunc func(id, note string, line int)

// Scanner implements engine.Scanner.
type Scanner struct{}

func (Scanner) Wants(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".pem", ".crt", ".cer", ".der", ".key", ".pub":
		return true
	}
	return name == "authorized_keys" || name == "known_hosts" ||
		(strings.HasPrefix(name, "id_") && filepath.Ext(name) == "")
}

func (Scanner) ScanFile(path, rel string) ([]engine.Finding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var findings []engine.Finding
	seen := map[string]bool{}
	add := func(id, note string, line int) {
		a, ok := rules.Lookup(id)
		a = role(a, note)
		key := fmt.Sprint(a.ID, ":", line)
		if !ok || seen[key] {
			return
		}
		seen[key] = true
		f := engine.NewFinding(a, rel, line)
		f.Match = note
		findings = append(findings, f)
	}

	rest, blocks := data, 0
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		offset := len(data) - len(rest) + bytes.Index(rest, []byte("-----BEGIN"))
		line := bytes.Count(data[:offset], []byte("\n")) + 1
		rest = next
		blocks++
		if err := scanBlock(block, line, add); err != nil {
			fmt.Fprintf(os.Stderr, "warning: %s:%d: %v\n", rel, line, err)
		}
	}
	if blocks == 0 {
		if cert, err := x509.ParseCertificate(data); err == nil {
			scanCert(cert, 1, add)
		} else {
			scanSSH(data, add)
		}
	}
	return findings, nil
}

func scanBlock(b *pem.Block, line int, add addFunc) error {
	var key any
	var err error
	switch b.Type {
	case "CERTIFICATE":
		cert, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return err
		}
		scanCert(cert, line, add)
		return nil
	case "PUBLIC KEY":
		key, err = x509.ParsePKIXPublicKey(b.Bytes)
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(b.Bytes)
	case "RSA PRIVATE KEY", "RSA PUBLIC KEY":
		add("rsa", b.Type, line)
	case "EC PRIVATE KEY":
		add("ecdsa", b.Type, line)
	case "DSA PRIVATE KEY":
		add("dsa", b.Type, line)
	case "OPENSSH PRIVATE KEY":
		for _, t := range []string{"ssh-rsa", "ssh-ed25519", "ssh-dss", "ecdsa-sha2-"} {
			if bytes.Contains(b.Bytes, []byte(t)) {
				add(sshAlgorithm(t), "OpenSSH private key", line)
			}
		}
	}
	if err != nil {
		return err
	}
	if p, ok := key.(interface{ Public() crypto.PublicKey }); ok {
		key = p.Public()
	}
	if id, name := keyInfo(key); id != "" {
		add(id, name+" ("+b.Type+")", line)
	}
	return nil
}

func keyInfo(pub any) (id, name string) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return "rsa", fmt.Sprintf("RSA-%d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ecdsa", "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "ed25519", "Ed25519"
	case *dsa.PublicKey:
		return "dsa", "DSA"
	case *ecdh.PublicKey:
		if k.Curve() == ecdh.X25519() {
			return "x25519", "X25519"
		}
		return "ecdh", "ECDH"
	}
	return "", ""
}

func scanCert(c *x509.Certificate, line int, add addFunc) {
	id, name := keyInfo(c.PublicKey)
	sig := c.SignatureAlgorithm.String()
	note := fmt.Sprintf("cert %s, signed %s, expires %s", name, sig, c.NotAfter.Format("2006-01-02"))
	add(id, note, line)
	switch {
	case strings.Contains(sig, "ML"): // ML-DSA is post-quantum
	case strings.Contains(sig, "ECDSA"):
		add("ecdsa", note, line)
	case strings.Contains(sig, "RSA"):
		add("rsa", note, line)
	case strings.Contains(sig, "DSA"):
		add("dsa", note, line)
	case strings.Contains(sig, "Ed25519"):
		add("ed25519", note, line)
	}
	if strings.Contains(sig, "SHA1") {
		add("sha1", note, line)
	}
	if strings.Contains(sig, "MD5") {
		add("md5", note, line)
	}
}

func sshAlgorithm(field string) string {
	switch {
	case field == "ssh-rsa":
		return "rsa"
	case field == "ssh-ed25519":
		return "ed25519"
	case field == "ssh-dss":
		return "dsa"
	case strings.HasPrefix(field, "ecdsa-sha2-"):
		return "ecdsa"
	}
	return ""
}

func scanSSH(data []byte, add addFunc) {
	for i, text := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(strings.TrimSpace(text), "#") {
			continue
		}
		for _, field := range strings.Fields(text) {
			if id := sshAlgorithm(field); id != "" {
				add(id, field, i+1)
			}
		}
	}
}
