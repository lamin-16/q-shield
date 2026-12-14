package certs

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestProbeTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	findings, summary, err := ProbeTLS(srv.Listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(summary, "MLKEM") || len(findings) == 0 {
		t.Fatalf("unexpected result: %s %+v", summary, findings)
	}
}
