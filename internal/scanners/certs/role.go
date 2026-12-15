package certs

import (
	"strings"

	"github.com/lamin-16/q-shield/internal/rules"
)

// role rates certificate and SSH key uses as authentication (signatures).
func role(a rules.Algorithm, note string) rules.Algorithm {
	for _, prefix := range []string{"cert ", "ssh-", "ecdsa-sha2-", "OpenSSH private key"} {
		if strings.HasPrefix(note, prefix) {
			return a.AsSignature()
		}
	}
	return a
}
