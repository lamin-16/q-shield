package source

import (
	"os"
	"path/filepath"
	"testing"
)

func module(t *testing.T, goLine, pkg string) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":  "module example.com/app\n\ngo " + goLine + "\n",
		"main.go": "package " + pkg + "\n\nimport \"net/http\"\n\nvar _ = http.StatusOK\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestGoModDefaults(t *testing.T) {
	cases := []struct {
		goLine, pkg string
		want        int
	}{
		{"1.22", "main", 1},
		{"1.25.1", "main", 0},
		{"1.22", "lib", 0},
	}
	for _, c := range cases {
		findings, _, err := Scan(module(t, c.goLine, c.pkg))
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) != c.want {
			t.Errorf("go %s package %s: %d findings, want %d: %+v", c.goLine, c.pkg, len(findings), c.want, findings)
		}
	}
}
