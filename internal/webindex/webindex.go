// Package webindex probes many hosts and renders a post-quantum readiness table.
package webindex

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lamin-16/q-shield/internal/scanners/certs"
)

// Row is the outcome for one host.
type Row struct {
	Host, Kex, Version, Cert, Err string
	PQ                            bool // negotiated by default
	Supported                     bool // negotiated, or completes when only the hybrid group is offered
}

func probe(host string, timeout time.Duration) Row {
	h, err := certs.Inspect(host, timeout)
	if err != nil {
		msg := err.Error()
		if i := strings.LastIndex(msg, ": "); i >= 0 {
			msg = msg[i+2:]
		}
		return Row{Host: host, Err: strings.ReplaceAll(msg, "|", "/")}
	}
	return Row{Host: host, Kex: h.Kex, Version: h.Version, Cert: h.CertKey, PQ: h.PostQuantum, Supported: h.PQSupported}
}

func rank(r Row) int {
	switch {
	case r.Err != "":
		return 3
	case r.PQ:
		return 0
	case r.Supported:
		return 1
	}
	return 2
}

// Run probes every host with a bounded number of workers.
func Run(hosts []string, workers int, timeout time.Duration) []Row {
	rows := make([]Row, len(hosts))
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i, host := range hosts {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			rows[i] = probe(host, timeout)
		}()
	}
	wg.Wait()
	sort.SliceStable(rows, func(a, b int) bool {
		if ra, rb := rank(rows[a]), rank(rows[b]); ra != rb {
			return ra < rb
		}
		return rows[a].Host < rows[b].Host
	})
	return rows
}

// WriteMarkdown renders the table. Key exchange is scored; certificates are only listed.
func WriteMarkdown(w io.Writer, rows []Row, at time.Time) error {
	pq, extra := 0, 0
	for _, r := range rows {
		switch {
		case r.PQ:
			pq++
		case r.Supported:
			extra++
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Post-quantum web index\n\nUpdated %s UTC. %d of %d hosts negotiated a post-quantum key exchange by default (%d%%); %d more support one when it is offered alone.\n\n",
		at.Format("2006-01-02"), pq, len(rows), 100*pq/max(1, len(rows)), extra)
	b.WriteString("✅ default · 🟡 supported, not preferred · ⚠️ classical only · ❌ unreachable\n\n")
	b.WriteString("| | Host | Key exchange | TLS | Certificate |\n|---|---|---|---|---|\n")
	for _, r := range rows {
		switch {
		case r.Err != "":
			fmt.Fprintf(&b, "| ❌ | %s | unreachable: %s | | |\n", r.Host, r.Err)
		case r.PQ:
			fmt.Fprintf(&b, "| ✅ | %s | %s | %s | %s |\n", r.Host, r.Kex, r.Version, r.Cert)
		case r.Supported:
			fmt.Fprintf(&b, "| 🟡 | %s | %s (hybrid supported) | %s | %s |\n", r.Host, r.Kex, r.Version, r.Cert)
		default:
			fmt.Fprintf(&b, "| ⚠️ | %s | %s | %s | %s |\n", r.Host, r.Kex, r.Version, r.Cert)
		}
	}
	b.WriteString("\nMethod: at most two handshakes per host from one network location with the default Go TLS client; the second offers only the hybrid group. Key exchange is what protects recorded traffic, so it is the score; certificates are listed but not scored. A host can negotiate differently for other clients or regions.\n")
	_, err := io.WriteString(w, b.String())
	return err
}
