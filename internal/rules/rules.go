// Package rules is the cryptographic knowledge base of Q-Shield.
package rules

import "strings"

type Threat string

const (
	Shor      Threat = "quantum-shor"
	Grover    Threat = "quantum-grover"
	Classical Threat = "classical-broken"
)

type Severity string

const (
	Critical Severity = "critical"
	High     Severity = "high"
	Low      Severity = "low"
)

type Algorithm struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Threat       Threat   `json:"threat"`
	Severity     Severity `json:"severity"`
	Replacements []string `json:"replacements"`
	Aliases      []string `json:"aliases"`
}

const (
	mlkem  = "ML-KEM (FIPS 203)"
	mldsa  = "ML-DSA (FIPS 204)"
	slhdsa = "SLH-DSA (FIPS 205)"
	sha    = "SHA-256 / SHA-3"
)

var catalog = []Algorithm{
	{"rsa", "RSA", Shor, Critical, []string{mlkem, mldsa}, []string{"rs256", "rs384", "rs512", "ps256", "ps384", "ps512", "rsa-oaep", "ssh-rsa"}},
	{"dh", "Diffie-Hellman", Shor, Critical, []string{mlkem}, []string{"dhe", "diffie-hellman"}},
	{"ecdh", "ECDH", Shor, Critical, []string{mlkem}, []string{"ecdhe", "ecdh-es"}},
	{"x25519", "X25519/X448", Shor, Critical, []string{mlkem}, []string{"x448", "curve25519"}},
	{"ecdsa", "ECDSA", Shor, High, []string{mldsa, slhdsa}, []string{"es256", "es384", "es512", "es256k", "secp256k1", "ecrecover", "ecc-nist-p256", "ecc-nist-p384", "ecc-nist-p521", "ecc-secg-p256k1"}},
	{"ed25519", "EdDSA", Shor, High, []string{mldsa, slhdsa}, []string{"ed448", "eddsa", "ssh-ed25519"}},
	{"dsa", "DSA", Shor, High, []string{mldsa, slhdsa}, []string{"ssh-dss"}},
	{"sha1", "SHA-1", Classical, High, []string{sha}, []string{"sha-1"}},
	{"md5", "MD5", Classical, High, []string{sha}, nil},
	{"aes128", "AES-128", Grover, Low, []string{"AES-256"}, []string{"a128gcm", "aes-128-gcm", "aes-128-cbc"}},
}

var normalizer = strings.NewReplacer("-", "", "_", "", " ", "")

func normalize(s string) string { return normalizer.Replace(strings.ToLower(s)) }

var index = buildIndex()

func buildIndex() map[string]Algorithm {
	m := make(map[string]Algorithm)
	for _, a := range catalog {
		m[normalize(a.ID)] = a
		for _, alias := range a.Aliases {
			m[normalize(alias)] = a
		}
	}
	return m
}

// Lookup matches a name or alias, ignoring case, "-", "_" and spaces.
func Lookup(name string) (Algorithm, bool) {
	a, ok := index[normalize(name)]
	if signatureNames[normalize(name)] {
		a = a.AsSignature()
	}
	return a, ok
}

// All returns a copy of the catalog.
func All() []Algorithm { return append([]Algorithm(nil), catalog...) }
