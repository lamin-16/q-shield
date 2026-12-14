package rules

import "testing"

func TestLookup(t *testing.T) {
	cases := map[string]string{"RS256": "rsa", "ssh-rsa": "rsa", "ES256": "ecdsa", "SHA-1": "sha1", "AES_128_GCM": "aes128"}
	for input, want := range cases {
		got, ok := Lookup(input)
		if !ok || got.ID != want {
			t.Errorf("Lookup(%q) = %q, %v; want %q", input, got.ID, ok, want)
		}
	}
}

func TestPostQuantumNotFlagged(t *testing.T) {
	for _, name := range []string{"ML-KEM-768", "ML-DSA-65", "SLH-DSA", "X25519MLKEM768", "SHA-256", "AES-256"} {
		if a, ok := Lookup(name); ok {
			t.Errorf("Lookup(%q) wrongly matched %s", name, a.ID)
		}
	}
}

func TestNoAliasCollisions(t *testing.T) {
	seen := map[string]string{}
	for _, a := range All() {
		for _, name := range append([]string{a.ID}, a.Aliases...) {
			key := normalize(name)
			if other, ok := seen[key]; ok && other != a.ID {
				t.Errorf("%q maps to %s and %s", name, other, a.ID)
			}
			seen[key] = a.ID
		}
	}
}
