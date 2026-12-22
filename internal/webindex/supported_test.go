package webindex

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSupportedButNotPreferred(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.X25519MLKEM768}}
	srv.StartTLS()
	defer srv.Close()
	rows := Run([]string{srv.Listener.Addr().String()}, 1, 3*time.Second)
	if len(rows) != 1 || rows[0].Err != "" {
		t.Fatalf("unexpected rows: %+v", rows)
	}
	if rows[0].PQ {
		t.Skip("the server picked the hybrid group on its own")
	}
	if !rows[0].Supported {
		t.Fatalf("hybrid support was not detected: %+v", rows[0])
	}
}
