package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/6kCraze/lanlord/internal/model"
	"github.com/6kCraze/lanlord/internal/store"
)

const testTarget = "10.0.0.0/24"

// scanFunc adapts a function to model.Scanner.
type scanFunc func(context.Context, model.ScanOptions, func(model.Event)) (*model.Scan, error)

func (f scanFunc) Scan(ctx context.Context, o model.ScanOptions, emit func(model.Event)) (*model.Scan, error) {
	return f(ctx, o, emit)
}

func testScan(id string, hosts ...model.Host) *model.Scan {
	now := time.Now().UTC()
	return &model.Scan{ID: id, Target: testTarget, StartedAt: now.Add(-time.Minute), FinishedAt: now, Ports: []int{22, 23}, Hosts: hosts}
}

func telnetHost(ip, mac string) model.Host {
	return model.Host{IP: ip, MAC: mac, Services: []model.Service{
		{Port: 23, Protocol: "tcp", State: model.StateOpen, Name: "telnet", Banner: "login:"},
	}}
}

// blockingScanner starts, reports one host, then waits to be released.
func blockingScanner(id string, release <-chan struct{}) scanFunc {
	return func(ctx context.Context, _ model.ScanOptions, emit func(model.Event)) (*model.Scan, error) {
		host := telnetHost("10.0.0.5", "")
		emit(model.Event{Type: model.EventStarted, ScanID: id})
		emit(model.Event{Type: model.EventHostFound, ScanID: id, Host: &host})
		emit(model.Event{Type: model.EventProgress, ScanID: id, Phase: "services", Done: 1, Total: 2})
		select {
		case <-release:
		case <-ctx.Done():
			emit(model.Event{Type: model.EventFailed, ScanID: id, Error: ctx.Err().Error()})
			return nil, ctx.Err()
		}
		emit(model.Event{Type: model.EventFinished, ScanID: id})
		return testScan(id, host), nil
	}
}

func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func newTestServer(t *testing.T, sc model.Scanner, st dataStore) (*Server, *httptest.Server) {
	t.Helper()
	if sc == nil {
		sc = scanFunc(func(context.Context, model.ScanOptions, func(model.Event)) (*model.Scan, error) {
			return nil, errors.New("unexpected scan")
		})
	}
	s, err := newServer(Config{Addr: "127.0.0.1:0", Scanner: sc, DefaultTarget: testTarget, Version: "test"}, st)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(func() {
		s.runner.shutdown()
		s.hub.close()
		ts.Close()
	})
	return s, ts
}

// call sends a request as the dashboard's own page would.
func call(t *testing.T, ts *httptest.Server, method, path, body string, edit ...func(*http.Request)) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if method != http.MethodGet {
		req.Header.Set("Origin", ts.URL)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, f := range edit {
		f(req)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(data)
}

func wantStatus(t *testing.T, resp *http.Response, body string, want int) {
	t.Helper()
	if resp.StatusCode != want {
		t.Fatalf("status %d, want %d; body %s", resp.StatusCode, want, body)
	}
	if want >= 400 {
		var e struct{ Error string }
		if err := json.Unmarshal([]byte(body), &e); err != nil || e.Error == "" {
			t.Fatalf("error body is not {\"error\": ...}: %s", body)
		}
	}
}

func decode[T any](t *testing.T, body string) T {
	t.Helper()
	var v T
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatalf("%v in %s", err, body)
	}
	return v
}

// openEvents connects to the event stream. next waits for the next event.
func openEvents(t *testing.T, base string) (next func() (model.Event, bool)) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	if got := resp.Header.Get("Content-Type"); got != "text/event-stream" {
		t.Fatalf("Content-Type %q", got)
	}
	lines := bufio.NewScanner(resp.Body)
	return func() (model.Event, bool) {
		for lines.Scan() {
			if data, ok := strings.CutPrefix(lines.Text(), "data: "); ok {
				return decode[model.Event](t, data), true
			}
		}
		return model.Event{}, false
	}
}

func wantEvents(t *testing.T, next func() (model.Event, bool), want ...model.EventType) model.Event {
	t.Helper()
	var last model.Event
	for _, w := range want {
		ev, ok := next()
		if !ok || ev.Type != w {
			t.Fatalf("got event %q (open %v), want %q", ev.Type, ok, w)
		}
		last = ev
	}
	return last
}

func TestNewRejectsBadConfig(t *testing.T) {
	db := newTestStore(t)
	sc := scanFunc(nil)
	tests := []struct {
		name string
		cfg  Config
		ok   bool
	}{
		{"valid", Config{Addr: "127.0.0.1:7777", Store: db, Scanner: sc}, true},
		{"ipv6 loopback", Config{Addr: "[::1]:7777", Store: db, Scanner: sc}, true},
		{"localhost", Config{Addr: "localhost:7777", Store: db, Scanner: sc}, true},
		{"all interfaces", Config{Addr: "0.0.0.0:7777", Store: db, Scanner: sc}, false},
		{"empty host", Config{Addr: ":7777", Store: db, Scanner: sc}, false},
		{"LAN address", Config{Addr: "192.168.1.5:7777", Store: db, Scanner: sc}, false},
		{"host name", Config{Addr: "example.com:7777", Store: db, Scanner: sc}, false},
		{"no store", Config{Addr: "127.0.0.1:7777", Scanner: sc}, false},
		{"no scanner", Config{Addr: "127.0.0.1:7777", Store: db}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := New(tt.cfg)
			if (err == nil) != tt.ok {
				t.Fatalf("err = %v, want ok %v", err, tt.ok)
			}
			if tt.name == "localhost" && s.addr != "127.0.0.1:7777" {
				t.Errorf("localhost was left to the resolver: %q", s.addr)
			}
		})
	}
}

func TestEmptyDatabase(t *testing.T) {
	_, ts := newTestServer(t, nil, newTestStore(t))
	resp, body := call(t, ts, "GET", "/api/overview", "")
	wantStatus(t, resp, body, 200)
	for _, want := range []string{`"scan":null`, `"letter":"-"`, `"devices":[]`, `"changes":[]`, `"findings":[]`} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s in %s", want, body)
		}
	}
	resp, body = call(t, ts, "GET", "/api/status", "")
	wantStatus(t, resp, body, 200)
	if got := decode[statusResponse](t, body); got != (statusResponse{Version: "test", DefaultTarget: testTarget}) {
		t.Errorf("status = %+v", got)
	}
}

func TestReadEndpoints(t *testing.T) {
	db := newTestStore(t)
	const mac = "aa:bb:cc:00:00:05"
	for _, scan := range []*model.Scan{
		testScan("one", telnetHost("10.0.0.5", mac)),
		testScan("two", telnetHost("10.0.0.5", mac), telnetHost("10.0.0.6", "")),
	} {
		if _, err := db.SaveScan(t.Context(), scan); err != nil {
			t.Fatal(err)
		}
	}
	_, ts := newTestServer(t, nil, db)

	tests := []struct {
		path   string
		status int
		want   string
	}{
		{"/api/scans", 200, `{"scans":[{"scan":{"id":"two"`},
		{"/api/scans/one", 200, `{"scan":{"id":"one"`},
		{"/api/scans/none", 404, ""},
		{"/api/scans/none/report.html", 404, ""},
		{"/api/devices/ip:10.0.0.99", 404, ""},
		{"/api/devices/mac:" + mac, 200, `"findings":[{`},
		{"/api/devices/mac%3A" + mac, 200, `"findings":[{`},
		{"/api/changes", 200, `"kind":"device_joined"`},
		{"/api/nothing", 404, ""},
		{"/js/", 404, ""},
		{"/", 200, "<!doctype html>"},
		{"/js/main.js", 200, "import"},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			resp, body := call(t, ts, "GET", tt.path, "")
			wantStatus(t, resp, body, tt.status)
			if !strings.Contains(body, tt.want) {
				t.Errorf("missing %s in %.300s", tt.want, body)
			}
		})
	}

	resp, body := call(t, ts, "POST", "/api/status", "")
	wantStatus(t, resp, body, 405)
	if got := resp.Header.Get("Allow"); got != "GET" {
		t.Errorf("Allow = %q", got)
	}
}

func TestReports(t *testing.T) {
	db := newTestStore(t)
	other := testScan("other", telnetHost("192.168.9.9", "aa:bb:cc:00:00:99"))
	other.Target = "192.168.9.0/24"
	for _, scan := range []*model.Scan{
		testScan("one", telnetHost("10.0.0.5", "aa:bb:cc:00:00:05"), telnetHost("10.0.0.7", "aa:bb:cc:00:00:07")),
		testScan("two", telnetHost("10.0.0.5", "aa:bb:cc:00:00:05")),
		other,
	} {
		if _, err := db.SaveScan(t.Context(), scan); err != nil {
			t.Fatal(err)
		}
	}
	_, ts := newTestServer(t, nil, db)

	for _, name := range []string{"devices.csv", "findings.csv"} {
		resp, body := call(t, ts, "GET", "/api/scans/two/"+name, "")
		if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/csv") ||
			!strings.Contains(resp.Header.Get("Content-Disposition"), name) || !strings.Contains(string(body), "ip") {
			t.Errorf("%s: %d %v %q", name, resp.StatusCode, resp.Header, body)
		}
	}
	resp, body := call(t, ts, "GET", "/api/scans/two/report.json", "")
	wantStatus(t, resp, body, 200)
	if cd := resp.Header.Get("Content-Disposition"); !strings.HasPrefix(cd, `attachment; filename="lanlord-`) {
		t.Errorf("Content-Disposition = %q", cd)
	}
	data := decode[struct{ Devices []model.Device }](t, body)
	var ids []string
	for _, d := range data.Devices {
		ids = append(ids, d.ID)
	}
	slices.Sort(ids)
	// The device that left is included as absent; another network's is not.
	if want := []string{"mac:aa:bb:cc:00:00:05", "mac:aa:bb:cc:00:00:07"}; !slices.Equal(ids, want) {
		t.Errorf("devices %q, want %q", ids, want)
	}

	resp, body = call(t, ts, "GET", "/api/scans/two/report.html", "")
	wantStatus(t, resp, body, 200)
	if got := resp.Header.Get("Content-Security-Policy"); got != reportCSP {
		t.Errorf("report CSP = %q", got)
	}
}

// A failed MAC lookup must not separate a device from its findings.
func TestFindingsFollowInheritedMAC(t *testing.T) {
	db := newTestStore(t)
	const id = "mac:aa:bb:cc:00:00:05"
	for _, scan := range []*model.Scan{
		testScan("one", telnetHost("10.0.0.5", "aa:bb:cc:00:00:05")),
		testScan("two", telnetHost("10.0.0.5", "")),
	} {
		if _, err := db.SaveScan(t.Context(), scan); err != nil {
			t.Fatal(err)
		}
	}
	_, ts := newTestServer(t, nil, db)
	for _, path := range []string{"/api/overview", "/api/devices/" + id, "/api/scans/two/report.json"} {
		resp, body := call(t, ts, "GET", path, "")
		wantStatus(t, resp, body, 200)
		if !strings.Contains(strings.ReplaceAll(body, `": "`, `":"`), `"device_id":"`+id+`"`) {
			t.Errorf("%s: finding is not linked to %s: %s", path, id, body)
		}
	}
}

func TestUpdateDevice(t *testing.T) {
	db := newTestStore(t)
	if _, err := db.SaveScan(t.Context(), testScan("one", telnetHost("10.0.0.5", ""))); err != nil {
		t.Fatal(err)
	}
	_, ts := newTestServer(t, nil, db)
	const path = "/api/devices/ip:10.0.0.5"
	steps := []struct {
		name, body string
		status     int
		label      string
		trusted    bool
	}{
		{"name", `{"label":"Printer"}`, 200, "Printer", false},
		{"trust keeps name", `{"trusted":true}`, 200, "Printer", true},
		{"clear name keeps trust", `{"label":""}`, 200, "", true},
		{"hostile name", `{"label":" \u001b[31mTV\u202e\u0000\n<b> "}`, 200, "TV <b>", true},
		{"long name", `{"label":"` + strings.Repeat("é", 100) + `"}`, 200, strings.Repeat("é", 32), true},
		{"unknown field", `{"id":"x"}`, 400, "", false},
		{"wrong type", `{"trusted":"yes"}`, 400, "", false},
	}
	for _, tt := range steps {
		t.Run(tt.name, func(t *testing.T) {
			resp, body := call(t, ts, "PATCH", path, tt.body)
			wantStatus(t, resp, body, tt.status)
			if tt.status != 200 {
				return
			}
			got := decode[deviceResponse](t, body).Device
			if got.Label != tt.label || got.Trusted != tt.trusted {
				t.Errorf("got %q trusted=%v", got.Label, got.Trusted)
			}
		})
	}
	resp, body := call(t, ts, "PATCH", "/api/devices/ip:10.0.0.9", `{"trusted":true}`)
	wantStatus(t, resp, body, 404)
}

func TestScanLifecycle(t *testing.T) {
	release := make(chan struct{})
	_, ts := newTestServer(t, blockingScanner("s1", release), newTestStore(t))
	early := openEvents(t, ts.URL)

	resp, body := call(t, ts, "POST", "/api/scans", `{"target":"10.0.0.0/24"}`)
	wantStatus(t, resp, body, 202)
	if body != `{"scan_id":"s1"}`+"\n" {
		t.Errorf("body %s", body)
	}
	resp, body = call(t, ts, "POST", "/api/scans", `{}`)
	wantStatus(t, resp, body, 409)
	wantEvents(t, early, model.EventStarted, model.EventHostFound, model.EventProgress)

	// The POST that started the scan has ended, and the scan is still running.
	_, body = call(t, ts, "GET", "/api/status", "")
	if got := decode[statusResponse](t, body); !got.Scanning || got.ScanID != "s1" {
		t.Errorf("status = %+v", got)
	}

	late := openEvents(t, ts.URL)
	wantEvents(t, late, model.EventStarted, model.EventHostFound, model.EventProgress)

	close(release)
	wantEvents(t, late, model.EventFinished)
	wantEvents(t, early, model.EventFinished)
	// Announced means saved and idle, so an immediate refetch sees the result.
	resp, body = call(t, ts, "GET", "/api/scans/s1", "")
	wantStatus(t, resp, body, 200)
	_, body = call(t, ts, "GET", "/api/status", "")
	if decode[statusResponse](t, body).Scanning {
		t.Error("still scanning after scan_finished")
	}
}

// A host found by address and completed with a MAC is one device: one entry in
// the snapshot, and one record once the scan is saved.
func TestHostGainsMACDuringScan(t *testing.T) {
	const mac = "aa:bb:cc:00:00:05"
	release := make(chan struct{})
	sc := scanFunc(func(_ context.Context, _ model.ScanOptions, emit func(model.Event)) (*model.Scan, error) {
		found, done := telnetHost("10.0.0.5", ""), telnetHost("10.0.0.5", mac)
		emit(model.Event{Type: model.EventStarted, ScanID: "s1"})
		emit(model.Event{Type: model.EventHostFound, ScanID: "s1", Host: &found})
		emit(model.Event{Type: model.EventHostDone, ScanID: "s1", Host: &done})
		emit(model.Event{Type: model.EventProgress, ScanID: "s1", Done: 1, Total: 1})
		<-release
		return testScan("s1", done), nil
	})
	_, ts := newTestServer(t, sc, newTestStore(t))
	early := openEvents(t, ts.URL)
	resp, body := call(t, ts, "POST", "/api/scans", `{}`)
	wantStatus(t, resp, body, 202)
	wantEvents(t, early, model.EventStarted, model.EventHostFound, model.EventHostDone, model.EventProgress)

	late := openEvents(t, ts.URL)
	if h := wantEvents(t, late, model.EventStarted, model.EventHostDone).Host; h.DeviceID() != "mac:"+mac {
		t.Errorf("snapshot has %s", h.DeviceID())
	}
	close(release)
	wantEvents(t, late, model.EventProgress, model.EventFinished)
	_, body = call(t, ts, "GET", "/api/overview", "")
	if d := decode[overviewResponse](t, body).Devices; len(d) != 1 || d[0].ID != "mac:"+mac {
		t.Errorf("devices = %+v", d)
	}
}

func TestCancelScan(t *testing.T) {
	_, ts := newTestServer(t, blockingScanner("s1", nil), newTestStore(t))
	resp, body := call(t, ts, "DELETE", "/api/scans/current", "")
	wantStatus(t, resp, body, 404)

	next := openEvents(t, ts.URL)
	resp, body = call(t, ts, "POST", "/api/scans", `{}`)
	wantStatus(t, resp, body, 202)
	wantEvents(t, next, model.EventStarted, model.EventHostFound, model.EventProgress)
	resp, body = call(t, ts, "DELETE", "/api/scans/current", "")
	wantStatus(t, resp, body, 202)
	if ev := wantEvents(t, next, model.EventFailed); ev.Error != "scan cancelled" {
		t.Errorf("error = %q", ev.Error)
	}
	resp, body = call(t, ts, "GET", "/api/scans/s1", "")
	wantStatus(t, resp, body, 404)
}

func TestStartScanRejections(t *testing.T) {
	calls := 0
	refuse := scanFunc(func(_ context.Context, o model.ScanOptions, emit func(model.Event)) (*model.Scan, error) {
		calls++
		if o.AllowPublic {
			t.Error("AllowPublic reached the scanner")
		}
		// The real scanner refuses silently, the demo announces it first.
		if o.Target == "10.0.1.0/24" {
			emit(model.Event{Type: model.EventFailed, ScanID: "s1", Error: "no"})
		}
		return nil, errors.New("refused by scanner")
	})
	_, ts := newTestServer(t, refuse, newTestStore(t))
	tests := []struct {
		name, body string
		status     int
		calls      int
	}{
		{"public network", `{"target":"8.8.8.0/24"}`, 400, 0},
		{"allow_public is refused", `{"target":"8.8.8.0/24","allow_public":true}`, 400, 0},
		{"AllowPublic is refused", `{"target":"10.0.0.0/24","AllowPublic":true}`, 400, 0},
		{"network too large", `{"target":"10.0.0.0/8"}`, 400, 0},
		{"not a network", `{"target":"; rm -rf /"}`, 400, 0},
		{"not JSON", `target=10.0.0.0/24`, 400, 0},
		{"two objects", `{} {}`, 400, 0},
		{"too large", `{"target":"` + strings.Repeat("1", maxBody) + `"}`, 413, 0},
		{"padding too large", `{}` + strings.Repeat(" ", maxBody), 413, 0},
		{"scanner fails without any event", `{"target":"10.0.0.0/24"}`, 400, 1},
		{"scanner fails with an event", `{"target":"10.0.1.0/24"}`, 400, 2},
		{"slot is free again", `{"target":"10.0.0.0/24"}`, 400, 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, body := call(t, ts, "POST", "/api/scans", tt.body)
			wantStatus(t, resp, body, tt.status)
			if calls != tt.calls {
				t.Errorf("scanner called %d times, want %d", calls, tt.calls)
			}
		})
	}
}

type brokenStore struct{ dataStore }

func (brokenStore) SaveScan(context.Context, *model.Scan) ([]model.Change, error) {
	return nil, errors.New("disk full at /secret/path")
}

func (brokenStore) ListChanges(context.Context, int) ([]model.Change, error) {
	return nil, errors.New("disk full at /secret/path")
}

func TestStoreFailures(t *testing.T) {
	release := make(chan struct{})
	_, ts := newTestServer(t, blockingScanner("s1", release), brokenStore{newTestStore(t)})
	next := openEvents(t, ts.URL)
	resp, body := call(t, ts, "POST", "/api/scans", `{}`)
	wantStatus(t, resp, body, 202)
	wantEvents(t, next, model.EventStarted, model.EventHostFound, model.EventProgress)
	close(release)
	if ev := wantEvents(t, next, model.EventFailed); !strings.Contains(ev.Error, "could not be saved") || strings.Contains(ev.Error, "secret") {
		t.Errorf("error = %q", ev.Error)
	}
	resp, body = call(t, ts, "GET", "/api/changes", "")
	wantStatus(t, resp, body, 500)
	if strings.Contains(body, "secret") {
		t.Errorf("internal details leaked: %s", body)
	}
}

// Short timeouts here stand in for the real ones, which would otherwise end
// every stream after half a minute.
func TestStreamOutlivesServerTimeouts(t *testing.T) {
	s, err := newServer(Config{Addr: "127.0.0.1:0", Scanner: scanFunc(nil)}, newTestStore(t))
	if err != nil {
		t.Fatal(err)
	}
	s.heartbeat = 20 * time.Millisecond
	srv := newHTTPServer(s.Handler())
	srv.ReadTimeout, srv.WriteTimeout = 100*time.Millisecond, 100*time.Millisecond
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	defer srv.Close()

	resp, err := http.Get("http://" + ln.Addr().String() + "/api/events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	lines, beats := bufio.NewScanner(resp.Body), 0
	for deadline := time.Now().Add(400 * time.Millisecond); time.Now().Before(deadline); {
		if !lines.Scan() {
			t.Fatalf("stream ended after %d heartbeats: %v", beats, lines.Err())
		}
		if lines.Text() == ": heartbeat" {
			beats++
		}
	}
	if beats < 5 {
		t.Errorf("only %d heartbeats", beats)
	}
}

func TestGracefulShutdown(t *testing.T) {
	s, err := newServer(Config{Addr: "127.0.0.1:0", Scanner: blockingScanner("s1", nil), DefaultTarget: testTarget}, newTestStore(t))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.serve(ctx, ln) }()

	base := "http://" + ln.Addr().String()
	next := openEvents(t, base)
	resp, body := call(t, &httptest.Server{URL: base}, "POST", "/api/scans", `{}`)
	wantStatus(t, resp, body, 202)
	wantEvents(t, next, model.EventStarted, model.EventHostFound, model.EventProgress)

	cancel()
	wantEvents(t, next, model.EventFailed)
	if _, open := next(); open {
		t.Error("stream still open")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(shutdownTimeout - time.Second):
		t.Fatal("shutdown waited for the event stream")
	}
	if _, err := s.runner.start(testTarget); !errors.Is(err, errShuttingDown) {
		t.Errorf("start after shutdown: %v", err)
	}
}

func TestHubDropsSlowClient(t *testing.T) {
	h := newHub()
	slow, _, err := h.subscribe()
	if err != nil {
		t.Fatal(err)
	}
	for range clientBuffer + 1 { // must not block, although nobody reads
		h.publish(model.Event{Type: model.EventProgress})
	}
	received := 0
	for range slow { // ends only because the hub closed the channel
		received++
	}
	if received != clientBuffer {
		t.Errorf("received %d buffered events, want %d", received, clientBuffer)
	}
	h.unsubscribe(slow) // closing twice would panic
}

func TestHubLimitsClients(t *testing.T) {
	h := newHub()
	for range maxClients {
		if _, _, err := h.subscribe(); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := h.subscribe(); !errors.Is(err, errHubFull) {
		t.Errorf("err = %v", err)
	}
}

func TestHubSnapshot(t *testing.T) {
	h := newHub()
	host := func(ip string, ty model.EventType) {
		h.publish(model.Event{Type: ty, Host: &model.Host{IP: ip}})
	}
	h.publish(model.Event{Type: model.EventStarted, ScanID: "s1"})
	host("10.0.0.1", model.EventHostFound)
	host("10.0.0.2", model.EventHostFound)
	host("10.0.0.1", model.EventHostDone)
	_, snapshot, _ := h.subscribe()
	if len(snapshot) != 3 || !bytes.Contains(snapshot[1], []byte("host_done")) {
		t.Errorf("want started, newest event of .1, and .2; got %s", snapshot)
	}
	h.publish(model.Event{Type: model.EventFinished})
	if _, snapshot, _ = h.subscribe(); len(snapshot) != 0 {
		t.Errorf("snapshot kept after the scan ended: %s", snapshot)
	}
}
