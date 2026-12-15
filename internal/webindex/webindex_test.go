package webindex

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRun(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	rows := Run([]string{"127.0.0.1:1", srv.Listener.Addr().String()}, 2, 3*time.Second)
	if len(rows) != 2 || rows[0].Err != "" || rows[1].Err == "" {
		t.Fatalf("unexpected rows: %+v", rows)
	}
	var out bytes.Buffer
	if err := WriteMarkdown(&out, rows, time.Unix(0, 0)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "| Host |") || !strings.Contains(out.String(), "unreachable") {
		t.Fatalf("unexpected table: %s", out.String())
	}
}
