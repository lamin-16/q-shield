package report

import (
	"io"
	"strings"
	"time"

	"github.com/lamin-16/q-shield/internal/engine"
)

var primitives = map[string]string{
	"QS-RSA": "pke", "QS-DH": "key-agree", "QS-ECDH": "key-agree", "QS-X25519": "key-agree",
	"QS-ECDSA": "signature", "QS-ED25519": "signature", "QS-DSA": "signature",
	"QS-SHA1": "hash", "QS-MD5": "hash", "QS-AES128": "block-cipher",
}

// WriteCBOM writes a CycloneDX 1.6 cryptographic bill of materials.
func WriteCBOM(w io.Writer, version string, _ int, findings []engine.Finding) error {
	places := map[string][]obj{}
	var order []engine.Finding
	for _, f := range findings {
		if places[f.RuleID] == nil {
			order = append(order, f)
		}
		places[f.RuleID] = append(places[f.RuleID], obj{"location": f.File, "line": max(1, f.Line)})
	}
	components := []obj{}
	for _, f := range order {
		level := 0
		if f.RuleID == "QS-AES128" {
			level = 1
		}
		components = append(components, obj{
			"type":    "cryptographic-asset",
			"bom-ref": strings.ToLower(f.RuleID),
			"name":    f.Algorithm,
			"cryptoProperties": obj{
				"assetType":           "algorithm",
				"algorithmProperties": obj{"primitive": primitives[f.RuleID], "nistQuantumSecurityLevel": level},
			},
			"evidence": obj{"occurrences": places[f.RuleID]},
		})
	}
	return encode(w, obj{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.6",
		"version":     1,
		"metadata": obj{
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"tools":     obj{"components": []obj{{"type": "application", "name": "qshield", "version": version}}},
		},
		"components": components,
	})
}
