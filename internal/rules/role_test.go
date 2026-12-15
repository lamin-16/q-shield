package rules

import "testing"

func TestSignatureContext(t *testing.T) {
	cases := map[string]Severity{"rsa": Critical, "RS256": High, "ssh-rsa": High, "ecdh": Critical}
	for name, want := range cases {
		if a, ok := Lookup(name); !ok || a.Severity != want {
			t.Errorf("Lookup(%q) severity = %s, want %s", name, a.Severity, want)
		}
	}
}
