// response-engine/pkg/server/server.go
//
// HTTP webhook server.
//
// Endpoints:
//   POST /webhook/falco   — receives Falco alerts via Falcosidekick
//   POST /webhook/ml      — receives ML service classification results
//   GET  /health          — liveness probe
//   GET  /ready           — readiness probe
//   GET  /metrics         — Prometheus text format metrics

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"time"

	"go.uber.org/zap"

	"github.com/your-org/ids-response-engine/pkg/detector"
	"github.com/your-org/ids-response-engine/pkg/responder"
)

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

// Server wraps an HTTP server that handles Falco and ML webhook events.
type Server struct {
	addr      string
	evaluator *detector.Evaluator
	responder *responder.Responder
	log       *zap.SugaredLogger
	http      *http.Server

	// counters for /metrics
	totalAlerts    atomic.Int64
	falcoAlerts    atomic.Int64
	mlAlerts       atomic.Int64
	actionsTotal   atomic.Int64
	errorsTotal    atomic.Int64
}

// New creates a Server.
func New(addr string, eval *detector.Evaluator, resp *responder.Responder, log *zap.SugaredLogger) *Server {
	s := &Server{
		addr:      addr,
		evaluator: eval,
		responder: resp,
		log:       log,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/webhook/falco", s.handleFalco)
	mux.HandleFunc("/webhook/ml", s.handleML)
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/ready", s.handleReady)
	mux.HandleFunc("/metrics", s.handleMetrics)

	s.http = &http.Server{
		Addr:         addr,
		Handler:      mux,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  60 * time.Second,
	}
	return s
}

// Run starts the HTTP server and blocks until ctx is cancelled.
func (s *Server) Run(ctx context.Context) error {
	errCh := make(chan error, 1)

	go func() {
		s.log.Infow("HTTP server listening", "addr", s.addr)
		if err := s.http.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- fmt.Errorf("http server: %w", err)
		}
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		s.log.Info("Shutting down HTTP server...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return s.http.Shutdown(shutdownCtx)
	}
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

// handleFalco processes webhook calls from Falcosidekick.
func (s *Server) handleFalco(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20)) // 1 MB cap
	if err != nil {
		s.log.Warnw("Failed to read Falco webhook body", "error", err)
		s.errorsTotal.Add(1)
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}

	alert, err := detector.NormaliseFalcoPayload(body)
	if err != nil {
		s.log.Warnw("Failed to parse Falco payload", "error", err, "body", string(body[:min(len(body), 512)]))
		s.errorsTotal.Add(1)
		http.Error(w, "parse error", http.StatusBadRequest)
		return
	}

	s.log.Infow("Falco alert received",
		"rule", alert.Rule, "priority", alert.Priority,
		"pod", alert.PodName, "ns", alert.Namespace)

	s.totalAlerts.Add(1)
	s.falcoAlerts.Add(1)
	s.processAlert(r.Context(), alert)
	w.WriteHeader(http.StatusOK)
}

// handleML processes ML classification results from the ML inference service.
// The ML service POSTs JSON matching the Alert schema (source="ml").
func (s *Server) handleML(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		s.log.Warnw("Failed to read ML webhook body", "error", err)
		s.errorsTotal.Add(1)
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}

	// ML alert payload — accepts the canonical Alert struct directly.
	// The ML service (Python FastAPI) serialises ClassificationResult
	// into this format before posting.
	var alert detector.Alert
	if err := json.Unmarshal(body, &alert); err != nil {
		s.log.Warnw("Failed to parse ML payload", "error", err)
		s.errorsTotal.Add(1)
		http.Error(w, "parse error", http.StatusBadRequest)
		return
	}
	alert.Source = "ml"

	// Fall back to ContainerID for PodName when the ML payload
	// only provides container_id (common in eBPF → ML pipeline).
	if alert.PodName == "" && alert.ContainerID != "" {
		alert.PodName = alert.ContainerID
	}

	// Only act on anomalous classifications
	if alert.MLLabel == "normal" {
		w.WriteHeader(http.StatusOK)
		return
	}

	s.log.Infow("ML alert received",
		"label", alert.MLLabel, "confidence", alert.MLConfidence,
		"pod", alert.PodName, "container", alert.ContainerID)

	s.totalAlerts.Add(1)
	s.mlAlerts.Add(1)
	s.processAlert(r.Context(), alert)
	w.WriteHeader(http.StatusOK)
}

// handleHealth is a simple liveness probe.
func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

// handleReady is the readiness probe.
func (s *Server) handleReady(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ready"}`))
}

// handleMetrics exposes basic counters in Prometheus text format.
func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintf(w,
		"# HELP ids_alerts_total Total alerts received\n"+
			"# TYPE ids_alerts_total counter\n"+
			"ids_alerts_total{source=\"falco\"} %d\n"+
			"ids_alerts_total{source=\"ml\"} %d\n"+
			"ids_alerts_total{source=\"all\"} %d\n"+
			"# HELP ids_actions_total Total response actions executed\n"+
			"# TYPE ids_actions_total counter\n"+
			"ids_actions_total %d\n"+
			"# HELP ids_errors_total Total processing errors\n"+
			"# TYPE ids_errors_total counter\n"+
			"ids_errors_total %d\n",
		s.falcoAlerts.Load(),
		s.mlAlerts.Load(),
		s.totalAlerts.Load(),
		s.actionsTotal.Load(),
		s.errorsTotal.Load(),
	)
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

func (s *Server) processAlert(ctx context.Context, alert detector.Alert) {
	decision := s.evaluator.Evaluate(alert)
	if err := s.responder.Execute(ctx, decision); err != nil {
		s.log.Errorw("Response action failed",
			"action", decision.Action,
			"pod", alert.PodName,
			"error", err,
		)
		s.errorsTotal.Add(1)
		return
	}
	s.actionsTotal.Add(1)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
