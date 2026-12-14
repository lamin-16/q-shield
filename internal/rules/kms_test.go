package rules

import "testing"

func TestCloudKeySpecs(t *testing.T) {
	if a, ok := Lookup("ECC_NIST_P256"); !ok || a.ID != "ecdsa" {
		t.Errorf("got %q, %v", a.ID, ok)
	}
}
