// Package admin provides a lightweight HTTP observability server exposing
// Prometheus/OpenMetrics counters (/metrics), active flow snapshots
// (/debug/flows), and liveness checks (/healthz) for a running engine.Engine.
package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/net/flow"
)

const (
	defaultFlowsLimit   = 1000
	maxFlowsLimit       = 10_000
	maxConcurrentFlows  = 2
	readHeaderTimeout   = 5 * time.Second
	readTimeout         = 10 * time.Second
	writeTimeout        = 30 * time.Second
	idleTimeout         = 60 * time.Second
	maxHeaderBytes      = 1 << 16 // 64 KiB
	shutdownTimeout     = 2 * time.Second
)

// Server serves /metrics, /debug/flows, and /healthz for an Engine.
type Server struct {
	eng      *engine.Engine
	logger   *slog.Logger
	ln       net.Listener
	srv      *http.Server
	flowsSem chan struct{}
	done     chan struct{}
	once     sync.Once
}

// Start binds an HTTP listener on addr and begins serving /metrics,
// /debug/flows, and /healthz in a background goroutine. Call Close to shut it
// down cleanly.
func Start(addr string, eng *engine.Engine, logger *slog.Logger) (*Server, error) {
	if addr == "" {
		return nil, fmt.Errorf("admin listen address must not be empty")
	}
	if eng == nil {
		return nil, fmt.Errorf("admin server requires a non-nil engine")
	}
	if logger == nil {
		logger = slog.Default()
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("admin listen %q: %w", addr, err)
	}
	if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
		if ip := tcpAddr.AddrPort().Addr().Unmap(); !ip.IsLoopback() {
			logger.Warn("admin server listening on non-loopback address without authentication",
				"addr", ln.Addr().String())
		}
	}

	s := &Server{
		eng:      eng,
		logger:   logger,
		ln:       ln,
		flowsSem: make(chan struct{}, maxConcurrentFlows),
		done:     make(chan struct{}),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", s.handleMetrics)
	mux.HandleFunc("GET /debug/flows", s.handleFlows)
	mux.HandleFunc("GET /healthz", s.handleHealthz)

	s.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
	}

	go func() {
		defer close(s.done)
		if err := s.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.logger.Error("admin server error", "addr", ln.Addr().String(), "err", err)
		}
	}()

	return s, nil
}

// Addr returns the bound listener address.
func (s *Server) Addr() string {
	return s.ln.Addr().String()
}

// Close gracefully shuts down the HTTP server. Safe to call multiple times.
func (s *Server) Close() error {
	if s == nil {
		return nil
	}
	var err error
	s.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		err = s.srv.Shutdown(ctx)
		if err != nil {
			_ = s.srv.Close()
		}
		<-s.done
	})
	return err
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ok\n"))
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	writePrometheus(w, s.eng.Metrics())
}

func (s *Server) handleFlows(w http.ResponseWriter, r *http.Request) {
	limit := defaultFlowsLimit
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			http.Error(w, "invalid limit parameter", http.StatusBadRequest)
			return
		}
		if n > maxFlowsLimit {
			n = maxFlowsLimit
		}
		limit = n
	}

	includeMeta := true
	if raw := r.URL.Query().Get("meta"); raw != "" {
		b, err := strconv.ParseBool(raw)
		if err != nil {
			http.Error(w, "invalid meta parameter", http.StatusBadRequest)
			return
		}
		includeMeta = b
	}

	select {
	case s.flowsSem <- struct{}{}:
	default:
		http.Error(w, "too many concurrent flow snapshot requests", http.StatusTooManyRequests)
		return
	}

	var snaps []flow.Snapshot
	func() {
		defer func() { <-s.flowsSem }()
		if tbl := s.eng.FlowTable(); tbl != nil {
			if includeMeta {
				snaps = tbl.Snapshot(limit)
			} else {
				snaps = tbl.SnapshotWithoutMeta(limit)
			}
		}
	}()
	if snaps == nil {
		snaps = []flow.Snapshot{}
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	enc := json.NewEncoder(w)
	if len(snaps) <= 100 {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(snaps); err != nil {
		s.logger.Warn("admin /debug/flows encode error", "err", err)
	}
}

// writePrometheus writes metrics in standard Prometheus text exposition
// format, grouping samples by metric family name in sorted order.
func writePrometheus(w io.Writer, metrics []engine.Metric) {
	if len(metrics) == 0 {
		return
	}
	byName := make(map[string][]engine.Metric)
	for _, m := range metrics {
		byName[m.Name] = append(byName[m.Name], m)
	}

	var b bytes.Buffer
	for _, name := range slices.Sorted(maps.Keys(byName)) {
		family := byName[name]
		if family[0].Help != "" {
			b.WriteString("# HELP ")
			b.WriteString(name)
			b.WriteByte(' ')
			_, _ = helpEscaper.WriteString(&b, family[0].Help)
			b.WriteByte('\n')
		}
		if family[0].Type != "" {
			fmt.Fprintf(&b, "# TYPE %s %s\n", name, family[0].Type)
		}
		for _, m := range family {
			b.WriteString(name)
			if len(m.Labels) == 1 {
				for k, v := range m.Labels {
					b.WriteByte('{')
					b.WriteString(k)
					b.WriteString(`="`)
					_, _ = labelValueEscaper.WriteString(&b, v)
					b.WriteString(`"}`)
				}
			} else if len(m.Labels) > 1 {
				b.WriteByte('{')
				for i, k := range slices.Sorted(maps.Keys(m.Labels)) {
					if i > 0 {
						b.WriteByte(',')
					}
					b.WriteString(k)
					b.WriteString(`="`)
					_, _ = labelValueEscaper.WriteString(&b, m.Labels[k])
					b.WriteByte('"')
				}
				b.WriteByte('}')
			}
			b.WriteByte(' ')
			b.WriteString(strconv.FormatFloat(m.Value, 'g', -1, 64))
			b.WriteByte('\n')
		}
	}
	_, _ = w.Write(b.Bytes())
}

var (
	helpEscaper       = strings.NewReplacer(`\`, `\\`, "\n", `\n`)
	labelValueEscaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)
)
