package rules

// signatureNames are spellings that only ever mean a signature use.
var signatureNames = map[string]bool{
	"rs256": true, "rs384": true, "rs512": true,
	"ps256": true, "ps384": true, "ps512": true, "sshrsa": true,
}

// AsSignature rates an authentication use: it is not exposed to
// harvest-now-decrypt-later, so RSA (the one dual-use algorithm) drops to high.
func (a Algorithm) AsSignature() Algorithm {
	if a.ID == "rsa" && a.Severity == Critical {
		a.Severity = High
	}
	return a
}
