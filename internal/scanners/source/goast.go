package source

import (
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/lamin-16/q-shield/internal/engine"
	"github.com/lamin-16/q-shield/internal/rules"
)

// goImports maps a crypto import path to the algorithm it brings in.
var goImports = map[string]string{
	"crypto/rsa":                     "rsa",
	"crypto/ecdsa":                   "ecdsa",
	"crypto/ecdh":                    "ecdh",
	"crypto/dsa":                     "dsa",
	"crypto/md5":                     "md5",
	"crypto/sha1":                    "sha1",
	"crypto/ed25519":                 "ed25519",
	"golang.org/x/crypto/ed25519":    "ed25519",
	"golang.org/x/crypto/curve25519": "x25519",
}

// x509Names are certificate signature constants that mix a hash and a key type.
var x509Names = map[string][]string{
	"MD5WithRSA":    {"md5", "rsa"},
	"SHA1WithRSA":   {"sha1", "rsa"},
	"ECDSAWithSHA1": {"ecdsa", "sha1"},
	"DSAWithSHA1":   {"dsa", "sha1"},
}

var rsaSign = map[string]bool{"SignPKCS1v15": true, "SignPSS": true, "VerifyPKCS1v15": true, "VerifyPSS": true}

var rsaCrypt = map[string]bool{
	"EncryptOAEP": true, "DecryptOAEP": true, "EncryptPKCS1v15": true,
	"DecryptPKCS1v15": true, "DecryptPKCS1v15SessionKey": true,
}

// suppressed honours qshield:ignore on the line, or qshield:ignore-next-line above it.
func suppressed(lines []string, line int) bool {
	if line < 1 || line > len(lines) {
		return false
	}
	if strings.Contains(lines[line-1], "qshield:ignore") {
		return true
	}
	return line >= 2 && strings.Contains(lines[line-2], "qshield:ignore-next-line")
}

// ScanFile reads Go files through the parser (imports and calls only, so
// comments and strings never count) and every other file as text.
func (s Scanner) ScanFile(file, rel string) ([]engine.Finding, error) {
	if !strings.HasSuffix(file, ".go") {
		return s.scanText(file, rel)
	}
	src, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	fset := gotoken.NewFileSet()
	tree, err := parser.ParseFile(fset, file, src, parser.SkipObjectResolution)
	if err != nil {
		return s.scanText(file, rel) // not valid Go: fall back to names
	}

	type hit struct {
		id, note string
		line     int
		sign     bool
	}
	var hits []hit
	seen := map[string]bool{}
	alias := map[string]string{} // local package name -> algorithm
	for _, imp := range tree.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		id, ok := goImports[p]
		if err != nil || !ok {
			continue
		}
		name := path.Base(p)
		if imp.Name != nil {
			name = imp.Name.Name
		}
		alias[name] = id
		if !seen[id] {
			seen[id] = true
			hits = append(hits, hit{id: id, note: "import " + p, line: fset.Position(imp.Pos()).Line})
		}
	}
	signs, crypts := 0, 0
	ast.Inspect(tree, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkg, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		if alias[pkg.Name] == "rsa" {
			if rsaSign[sel.Sel.Name] {
				signs++
			}
			if rsaCrypt[sel.Sel.Name] {
				crypts++
			}
		}
		if pkg.Name == "x509" {
			for _, id := range x509Names[sel.Sel.Name] {
				if !seen[id] {
					seen[id] = true
					hits = append(hits, hit{id: id, note: "x509." + sel.Sel.Name, line: fset.Position(sel.Pos()).Line, sign: true})
				}
			}
		}
		return true
	})
	sort.SliceStable(hits, func(a, b int) bool { return hits[a].line < hits[b].line })

	lines := strings.Split(string(src), "\n")
	var findings []engine.Finding
	for _, h := range hits {
		a, ok := rules.Lookup(h.id)
		if !ok || suppressed(lines, h.line) {
			continue
		}
		if h.id == "rsa" && !h.sign && signs > 0 && crypts == 0 {
			h.sign = true
			h.note += " (sign and verify only)"
		}
		if h.sign {
			a = a.AsSignature()
		}
		f := engine.NewFinding(a, rel, h.line)
		f.Match = h.note
		findings = append(findings, f)
	}
	return findings, nil
}
