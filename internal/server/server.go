// Package server provides the local dashboard: a JSON API, a live event
// stream and the embedded web interface. It only ever listens on loopback.
package server

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/6kCraze/lanlord/internal/checks"
	"github.com/6kCraze/lanlord/internal/model"
	"github.com/6kCraze/lanlord/internal/store"
)

//go:embed web
var webFiles embed.FS

const shutdownTimeout = 5 * time.Second

// Config holds everything the server needs. There is deliberately no
// "allow public targets" setting: that choice exists only on the command line.
type Config struct {
	Addr          string // loopback only, for example "127.0.0.1:8080"
	Store         *store.Store
	Scanner       model.Scanner
	DefaultTarget string
	Demo          bool
	Version       string
	Evaluate      func(*model.Scan) model.Grade // nil means the built-in rules
}

// dataStore is the part of *store.Store the server uses. It lets the tests
// provoke failures that a real database will not produce on demand.
type dataStore interface {
	SaveScan(context.Context, *model.Scan) ([]model.Change, error)
	ListScans(ctx context.Context, limit int) ([]model.Scan, error)
	GetScan(ctx context.Context, id string) (*model.Scan, error)
	LatestScan(context.Context) (*model.Scan, error)
	ListDevices(context.Context) ([]model.Device, error)
	GetDevice(ctx context.Context, id string) (*model.Device, error)
	UpdateDevice(ctx context.Context, id, label string, trusted bool) error
	ListChanges(ctx context.Context, limit int) ([]model.Change, error)
}

type Server struct {
	cfg       Config
	addr      string
	store     dataStore
	hub       *hub
	runner    *runner
	handler   http.Handler
	heartbeat time.Duration

	// updateMu makes PATCH's read-then-write of a device atomic.
	updateMu sync.Mutex
}

func New(cfg Config) (*Server, error) {
	// Checked here because a nil *store.Store inside an interface is not nil.
	if cfg.Store == nil {
		return nil, errors.New("server: Config.Store is required")
	}
	return newServer(cfg, cfg.Store)
}

func newServer(cfg Config, st dataStore) (*Server, error) {
	if cfg.Scanner == nil {
		return nil, errors.New("server: Config.Scanner is required")
	}
	addr, err := loopbackAddr(cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	assets, err := fs.Sub(webFiles, "web")
	if err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	if cfg.Evaluate == nil {
		cfg.Evaluate = checks.Evaluate
	}
	h := newHub()
	s := &Server{
		cfg: cfg, addr: addr, store: st, hub: h,
		runner:    newRunner(cfg.Scanner, st, h),
		heartbeat: heartbeatPeriod,
	}
	s.handler = protect(s.routes(assets))
	return s, nil
}

// Handler returns the complete application, security checks included.
func (s *Server) Handler() http.Handler { return s.handler }

func (s *Server) routes(assets fs.FS) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("GET /api/overview", s.handleOverview)
	mux.HandleFunc("GET /api/scans", s.handleScans)
	mux.HandleFunc("POST /api/scans", s.handleStartScan)
	mux.HandleFunc("DELETE /api/scans/current", s.handleCancelScan)
	mux.HandleFunc("GET /api/scans/{id}", s.handleScan)
	mux.HandleFunc("GET /api/scans/{id}/report.json", s.handleReportJSON)
	mux.HandleFunc("GET /api/scans/{id}/report.html", s.handleReportHTML)
	mux.HandleFunc("GET /api/scans/{id}/devices.csv", s.handleDevicesCSV)
	mux.HandleFunc("GET /api/scans/{id}/findings.csv", s.handleFindingsCSV)
	mux.HandleFunc("GET /api/devices/{id}", s.handleDevice)
	mux.HandleFunc("PATCH /api/devices/{id}", s.handleUpdateDevice)
	mux.HandleFunc("GET /api/changes", s.handleChanges)
	mux.HandleFunc("GET /api/events", s.handleEvents)
	mux.Handle("GET /", staticFiles(assets))
	return jsonMethodErrors(mux)
}

// jsonMethodErrors replaces ServeMux's plain-text 405 with the API's error
// format. "GET /" matches every GET, so an unmatched request can only have
// the wrong method.
func jsonMethodErrors(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, pattern := mux.Handler(r); pattern != "" {
			mux.ServeHTTP(w, r)
			return
		}
		var allowed []string
		for _, method := range []string{"GET", "POST", "PATCH", "DELETE"} {
			probe := r.Clone(r.Context())
			probe.Method = method
			if _, pattern := mux.Handler(probe); pattern != "" {
				allowed = append(allowed, method)
			}
		}
		w.Header().Set("Allow", strings.Join(allowed, ", "))
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	})
}

func staticFiles(assets fs.FS) http.Handler {
	files := http.FileServerFS(assets)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		// FileServer would list directories, and unknown API paths land here.
		if strings.HasPrefix(path, "/api/") || (path != "/" && strings.HasSuffix(path, "/")) {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		// Set explicitly: Go consults the operating system's MIME table, and
		// with nosniff a wrong entry there would stop every module loading.
		if strings.HasSuffix(path, ".js") {
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		}
		files.ServeHTTP(w, r)
	})
}

func newHTTPServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second, // handleEvents sets its own
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    32 << 10,
	}
}

// ListenAndServe runs until ctx is cancelled, then shuts down cleanly. When it
// returns, no scan is running and the store can be closed.
func (s *Server) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		s.runner.shutdown()
		return fmt.Errorf("server: %w", err)
	}
	return s.serve(ctx, ln)
}

func (s *Server) serve(ctx context.Context, ln net.Listener) error {
	srv := newHTTPServer(s.handler)
	failed := make(chan error, 1)
	go func() { failed <- srv.Serve(ln) }()

	var serveErr error
	select {
	case serveErr = <-failed:
	case <-ctx.Done():
	}

	// Order matters: stop the scan so browsers hear that it was cancelled, end
	// the event streams, and only then wait for requests to drain. Shutdown
	// alone would wait for the endless streams until its timeout.
	s.runner.shutdown()
	s.hub.close()
	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(stopCtx); err != nil {
		srv.Close()
	}
	if serveErr != nil {
		return fmt.Errorf("server: %w", serveErr)
	}
	return nil
}
