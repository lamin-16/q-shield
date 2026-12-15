package report

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/lamin-16/q-shield/internal/engine"
	"github.com/lamin-16/q-shield/internal/rules"
)

func TestMap(t *testing.T) {
	a, ok := rules.Lookup("rsa")
	if !ok {
		t.Fatal("no rsa rule")
	}
	findings := []engine.Finding{engine.NewFinding(a, "<x>.go", 1)}
	if score, grade := Score(findings); score != 75 || grade != "B" {
		t.Fatalf("score %d %s", score, grade)
	}
	var out bytes.Buffer
	if err := WriteMap(&out, "test", 1, findings); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "<x>") {
		t.Fatal("unescaped file name")
	}
	dec := xml.NewDecoder(&out)
	for {
		if _, err := dec.Token(); errors.Is(err, io.EOF) {
			return
		} else if err != nil {
			t.Fatal(err)
		}
	}
}
