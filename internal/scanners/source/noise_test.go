package source

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNoise(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"a.ts": "// uses md5 here\n/* sha1 */\n * rsa in a doc block\nconst h = md5(x)\n",
		"b.js": "const dsa = await import('@noble/post-quantum/ml-dsa.js');\n",
		"c.py": "# md5 mention\nx = md5(y)\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	findings, _, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, f := range findings {
		got[f.File] = f.Line
	}
	if len(findings) != 2 || got["a.ts"] != 4 || got["c.py"] != 2 {
		t.Fatalf("unexpected findings: %+v", findings)
	}
}
