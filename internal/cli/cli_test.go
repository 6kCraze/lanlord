package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/6kCraze/lanlord/internal/model"
)

// scanFunc lets a plain function act as a scanner.
type scanFunc func(context.Context, model.ScanOptions, func(model.Event)) (*model.Scan, error)

func (f scanFunc) Scan(ctx context.Context, o model.ScanOptions, emit func(model.Event)) (*model.Scan, error) {
	return f(ctx, o, emit)
}

type fakeStore struct {
	changes []model.Change
	saveErr error
	saved   int
	closed  bool
}

func (f *fakeStore) SaveScan(context.Context, *model.Scan) ([]model.Change, error) {
	f.saved++
	return f.changes, f.saveErr
}
func (f *fakeStore) ListScans(context.Context, int) ([]model.Scan, error) {
	return []model.Scan{*hostileScan()}, nil
}
func (f *fakeStore) ListDevices(context.Context) ([]model.Device, error) {
	return []model.Device{{ID: "mac:02:00:00:00:00:01", Label: "My\x1b[31m router", Online: true, Host: hostileScan().Hosts[0]}}, nil
}
func (f *fakeStore) Close() error { f.closed = true; return nil }

// hostileScan has a device that tries to attack the terminal through its name.
func hostileScan() *model.Scan {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	return &model.Scan{
		ID: "s1", Target: "192.168.1.0/24", StartedAt: at, FinishedAt: at.Add(3 * time.Second), Ports: []int{80},
		Hosts: []model.Host{{
			IP: "192.168.1.1", MAC: "02:00:00:00:00:01", Gateway: true,
			Hostname: "evil\x1b]0;owned\x07\x1b[2J\nFAKE LINE", Vendor: "V\x1b[31mendor",
			Services: []model.Service{{Port: 80, Name: "http\x1b[5m", State: model.StateOpen, Guessed: true}},
		}},
	}
}

type harness struct {
	*app
	out, err bytes.Buffer
	store    *fakeStore
	opts     model.ScanOptions // seen by the last scan
}

func newHarness() *harness {
	h := &harness{store: &fakeStore{changes: []model.Change{
		{Kind: model.DeviceJoined, IP: "192.168.1.9", Summary: "evil\x1b[31m joined the network"},
	}}}
	scanner := scanFunc(func(ctx context.Context, o model.ScanOptions, emit func(model.Event)) (*model.Scan, error) {
		h.opts = o
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		scan := hostileScan()
		if emit != nil {
			emit(model.Event{Type: model.EventStarted, Phase: "discovery", Total: 254})
			emit(model.Event{Type: model.EventHostDone, Phase: "services", Host: &scan.Hosts[0]})
		}
		return scan, nil
	})
	open := func() (inventory, error) { return h.store, nil }
	h.app = &app{stdout: &h.out, stderr: &h.err, deps: deps{
		scanner:      func() model.Scanner { return scanner },
		open:         func(string) (inventory, error) { return open() },
		localNetwork: func() (string, error) { return "192.168.1.0/24", nil },
		target: func(t string, public bool) (string, error) {
			if t == "8.8.8.8" && !public {
				return "", errors.New("8.8.8.8 is a public address")
			}
			return t, nil
		},
		parsePorts: func(s string) ([]int, error) {
			n, err := strconv.Atoi(s)
			return []int{n}, err
		},
		evaluate: func(*model.Scan) model.Grade {
			return model.Grade{Letter: "C", Score: 71, Reasons: []string{"One weak spot"},
				Counts: map[model.Severity]int{model.High: 1},
				Findings: []model.Finding{{Severity: model.High, Title: "Bad\x1b[2J thing", IP: "192.168.1.1", Port: 80,
					DeviceID: "mac:02:00:00:00:00:01", Fix: "Turn it off."}}}
		},
		writeJSON:   func(w io.Writer, r results) error { return json.NewEncoder(w).Encode(r.scan) },
		writeHTML:   func(w io.Writer, r results) error { _, err := io.WriteString(w, "<html>"); return err },
		serve:       func(ctx context.Context, _ serveConfig) error { <-ctx.Done(); return nil },
		demoServe:   func(ctx context.Context, _ serveConfig) error { <-ctx.Done(); return nil },
		demoScanner: func() model.Scanner { return scanner },
		demoOpen:    func(context.Context) (inventory, error) { return open() },
		openBrowser: func(string) error { return nil },
	}}
	h.app.loadPolicy = func(string) (func(*model.Scan) model.Grade, error) { return h.app.evaluate, nil }
	h.app.notify = func(context.Context, alert) error { return nil }
	h.app.writeCSV = func(devices, findings io.Writer, _ results) error {
		_, err := io.WriteString(devices, "devices")
		return errors.Join(err, func() error { _, err := io.WriteString(findings, "findings"); return err }())
	}
	return h
}

func TestExitCodes(t *testing.T) {
	db := filepath.Join(t.TempDir(), "x.db")
	if err := os.WriteFile(db, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		args string
		want int
	}{
		{"", exitOK},
		{"help", exitOK},
		{"--help", exitOK},
		{"version", exitOK},
		{"scan --help", exitOK},
		{"scan", exitOK},
		{"scan 192.168.1.0/24 --json", exitOK},
		{"--no-color scan", exitOK},
		{"scan 8.8.8.8 --allow-public", exitOK},
		{"demo --cli", exitOK},
		{"devices --db " + db, exitOK},
		{"history --json --db " + db, exitOK},

		{"devices --db /nonexistent/lanlord.db", exitError},

		{"nonsense", exitUsage},
		{"scan --nonsense", exitUsage},
		{"scan one two", exitUsage},
		{"scan 8.8.8.8", exitUsage},
		{"scan --ports abc", exitUsage},
		{"scan --rate 0", exitUsage},
		{"scan --timeout -1s", exitUsage},
		{"scan --report /nonexistent/r.html", exitUsage},
		{"watch --interval 59s", exitUsage},
		{"serve --port 0", exitUsage},
		{"serve --port 70000", exitUsage},
		{"serve --open --no-open", exitUsage},
		{"serve extra", exitUsage},
		{"history --limit 0", exitUsage},
		{"version extra", exitUsage},
	}
	for _, tt := range tests {
		t.Run(tt.args, func(t *testing.T) {
			h := newHarness()
			if got := h.run(t.Context(), strings.Fields(tt.args)); got != tt.want {
				t.Errorf("exit %d, want %d\nstderr: %s", got, tt.want, &h.err)
			}
			if tt.want != exitOK && (h.out.Len() > 0 || h.err.Len() == 0) {
				t.Errorf("errors belong on stderr only; stdout %q, stderr %q", &h.out, &h.err)
			}
		})
	}
}

func TestInterruptedExitCode(t *testing.T) {
	for _, args := range []string{"scan", "scan --json", "watch", "demo --cli", "serve --port 7999", "demo --port 7999"} {
		t.Run(args, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			h := newHarness()
			if got := h.run(ctx, strings.Fields(args)); got != exitInterrupted {
				t.Errorf("exit %d, want 130; stderr %s", got, &h.err)
			}
			if h.store.saved != 0 {
				t.Error("an interrupted scan was saved")
			}
		})
	}
}

func TestScanFlagsReachScanner(t *testing.T) {
	h := newHarness()
	args := "scan --ports 22 10.0.0.0/24 --rate 50 --timeout 300ms --allow-public --no-save"
	if code := h.run(t.Context(), strings.Fields(args)); code != exitOK {
		t.Fatalf("exit %d: %s", code, &h.err)
	}
	want := model.ScanOptions{Target: "10.0.0.0/24", Ports: []int{22}, RatePerSec: 50, Timeout: 300 * time.Millisecond, AllowPublic: true}
	if !reflect.DeepEqual(h.opts, want) {
		t.Errorf("options %+v, want %+v", h.opts, want)
	}
	if h.store.saved != 0 {
		t.Error("--no-save still saved")
	}
}

func TestJSONIsPure(t *testing.T) {
	h := newHarness()
	if code := h.run(t.Context(), []string{"scan", "--json"}); code != exitOK {
		t.Fatalf("exit %d", code)
	}
	dec := json.NewDecoder(&h.out)
	var scan model.Scan
	if err := dec.Decode(&scan); err != nil {
		t.Fatalf("stdout is not JSON: %v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		t.Error("stdout has something after the JSON document")
	}
	if !strings.Contains(h.err.String(), permission) {
		t.Error("the permission reminder is missing from stderr")
	}
}

func TestPipedOutputHasNoEscapes(t *testing.T) {
	db := filepath.Join(t.TempDir(), "x.db")
	if err := os.WriteFile(db, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range []string{"help", "scan", "demo --cli", "devices --db " + db, "history --db " + db} {
		h := newHarness()
		if code := h.run(t.Context(), strings.Fields(args)); code != exitOK {
			t.Fatalf("%s: exit %d: %s", args, code, &h.err)
		}
		if out := h.out.String() + h.err.String(); strings.ContainsAny(out, "\x1b\x07\r") {
			t.Errorf("%s: control characters in piped output: %q", args, out)
		}
		for line := range strings.Lines(h.out.String()) {
			if strings.HasPrefix(strings.TrimSpace(line), "FAKE LINE") {
				t.Errorf("%s: a hostname forged its own output line", args)
			}
		}
	}
}

func TestSummaryContents(t *testing.T) {
	h := newHarness()
	h.run(t.Context(), []string{"scan"})
	for _, want := range []string{"192.168.1.1", "My router (gateway)", "Vendor", "80/http?", "? = guessed", "Score 71/100", "1 high", "Bad thing", "Fix: Turn it off.", "evil joined the network"} {
		if !strings.Contains(h.out.String(), want) {
			t.Errorf("summary lacks %q:\n%s", want, &h.out)
		}
	}
}

func TestReportFileIsPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r.html")
	h := newHarness()
	if code := h.run(t.Context(), []string{"scan", "--report", path}); code != exitOK {
		t.Fatalf("exit %d: %s", code, &h.err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 || info.Size() == 0 {
		t.Errorf("mode %v, size %d", info.Mode(), info.Size())
	}
}

func TestWatchSurvivesFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness()
		scans := 0
		h.scanner = func() model.Scanner {
			return scanFunc(func(ctx context.Context, _ model.ScanOptions, _ func(model.Event)) (*model.Scan, error) {
				scans++
				if scans == 2 {
					return nil, errors.New("network is down")
				}
				return hostileScan(), nil
			})
		}
		ctx, cancel := context.WithTimeout(t.Context(), 11*time.Minute)
		defer cancel()
		if code := h.run(ctx, []string{"watch"}); code != exitInterrupted {
			t.Errorf("exit %d", code)
		}
		if scans != 3 || h.store.saved != 2 {
			t.Errorf("%d scans, %d saved; want 3 and 2", scans, h.store.saved)
		}
		if !strings.Contains(h.err.String(), "network is down") {
			t.Error("the failed scan was not mentioned")
		}
		if n := strings.Count(h.out.String(), "joined the network"); n != 2 {
			t.Errorf("printed %d changes, want 2:\n%s", n, &h.out)
		}
		if !h.store.closed {
			t.Error("database left open")
		}
	})
}

func TestWatchIsQuietWithoutChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness()
		h.store.changes = nil
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Minute)
		defer cancel()
		h.run(ctx, []string{"watch"})
		if h.out.Len() != 0 {
			t.Errorf("printed %q", &h.out)
		}
	})
}

func TestServeOpensBrowserWhenReady(t *testing.T) {
	for _, flag := range []string{"--open", "--no-open"} {
		t.Run(flag, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, `{"version":"test"}`)
			}))
			defer srv.Close()
			_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			h := newHarness()
			var opened string
			h.openBrowser = func(url string) error { opened = url; return nil }
			h.serve = func(ctx context.Context, cfg serveConfig) error {
				if !strings.HasPrefix(cfg.addr, "127.0.0.1:") {
					t.Errorf("serving on %s", cfg.addr)
				}
				time.Sleep(500 * time.Millisecond) // give the readiness poll time to succeed
				return errors.New("stopped by test")
			}
			if code := h.run(t.Context(), []string{"serve", flag, "--port", port}); code != exitError {
				t.Errorf("exit %d", code)
			}
			want := ""
			if flag == "--open" {
				want = srv.URL
			}
			if opened != want {
				t.Errorf("opened %q, want %q", opened, want)
			}
		})
	}
}
