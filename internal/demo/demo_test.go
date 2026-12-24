package demo

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/6kCraze/lanlord/internal/checks"
	"github.com/6kCraze/lanlord/internal/model"
	"github.com/6kCraze/lanlord/internal/store"
)

// run performs one demo scan. Inside a synctest bubble the eight seconds pass
// on a fake clock, so the real pacing is tested without waiting for it.
func run(t *testing.T, opts model.ScanOptions) (*model.Scan, []model.Event) {
	t.Helper()
	var events []model.Event
	scan, err := NewScanner().Scan(t.Context(), opts, func(e model.Event) { events = append(events, e) })
	if err != nil {
		t.Fatal(err)
	}
	return scan, events
}

func TestScanIsDeterministic(t *testing.T) {
	var scans [2]*model.Scan
	var events [2][]model.Event
	for i := range scans {
		synctest.Test(t, func(t *testing.T) { scans[i], events[i] = run(t, model.ScanOptions{}) })
	}
	if !reflect.DeepEqual(scans[0], scans[1]) || !reflect.DeepEqual(events[0], events[1]) {
		t.Error("two identical demo scans gave different results")
	}
}

func TestScanEvents(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		scan, events := run(t, model.ScanOptions{Target: Target})
		if d := scan.FinishedAt.Sub(scan.StartedAt); d < 7*time.Second || d > 9*time.Second {
			t.Errorf("scan took %v, want about 8s", d)
		}
		count := map[model.EventType]int{}
		for _, e := range events {
			count[e.Type]++
			if e.ScanID != scan.ID || e.At.IsZero() {
				t.Errorf("event %s lacks scan id or time", e.Type)
			}
			if e.Type == model.EventHostFound && len(e.Host.Services) != 0 {
				t.Errorf("host_found for %s already has services", e.Host.IP)
			}
		}
		n := len(scan.Hosts)
		if count[model.EventHostFound] != n || count[model.EventHostDone] != n {
			t.Errorf("found %d, done %d, want %d of each", count[model.EventHostFound], count[model.EventHostDone], n)
		}
		if events[0].Type != model.EventStarted || events[len(events)-1].Type != model.EventFinished {
			t.Error("events must begin with started and end with finished")
		}
	})
}

func TestScanCancellation(t *testing.T) {
	for _, after := range []time.Duration{0, time.Second, 5 * time.Second} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), after)
			defer cancel()
			start := time.Now()
			var last model.Event
			scan, err := NewScanner().Scan(ctx, model.ScanOptions{}, func(e model.Event) { last = e })
			if scan != nil || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("got scan %v, err %v", scan, err)
			}
			if took := time.Since(start); took != after {
				t.Errorf("returned after %v, want %v", took, after)
			}
			if last.Type != model.EventFailed {
				t.Errorf("last event %q, want failure", last.Type)
			}
		})
	}
}

func TestScanOptions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		scan, _ := run(t, model.ScanOptions{Ports: []int{80, 22, 80}})
		if !slices.Equal(scan.Ports, []int{22, 80}) {
			t.Errorf("ports %v", scan.Ports)
		}
		for _, h := range scan.Hosts {
			for _, s := range h.Services {
				if s.Port != 22 && s.Port != 80 {
					t.Errorf("%s reports port %d, which was not probed", h.IP, s.Port)
				}
			}
		}
		if _, err := NewScanner().Scan(t.Context(), model.ScanOptions{Target: "10.0.0.0/24"}, nil); err == nil {
			t.Error("demo claimed to scan a network it does not have")
		}
	})
}

func TestNetworkIsFictional(t *testing.T) {
	scans := append(history(time.Now()), &model.Scan{Hosts: currentHosts(), Ports: ports})
	for _, scan := range scans {
		if len(scan.Hosts) < 12 {
			t.Errorf("%s has only %d hosts", scan.ID, len(scan.Hosts))
		}
		if !slices.IsSortedFunc(scan.Hosts, func(a, b model.Host) int {
			return netip.MustParseAddr(a.IP).Compare(netip.MustParseAddr(b.IP))
		}) {
			t.Errorf("%s hosts are not sorted", scan.ID)
		}
		for _, h := range scan.Hosts {
			if !netip.MustParsePrefix(Target).Contains(netip.MustParseAddr(h.IP)) {
				t.Errorf("%s is outside %s", h.IP, Target)
			}
			if !strings.HasPrefix(h.MAC, "02:") {
				t.Errorf("%s is not locally administered", h.MAC)
			}
			if h.Services == nil {
				t.Errorf("%s services are nil", h.IP)
			}
			for _, s := range h.Services {
				if !slices.Contains(ports, s.Port) {
					t.Errorf("port %d open but not probed", s.Port)
				}
			}
		}
	}
}

func TestGradeIsInteresting(t *testing.T) {
	g := checks.Evaluate(&model.Scan{Target: Target, Ports: ports, Hosts: currentHosts()})
	t.Logf("grade %s, score %d, counts %v", g.Letter, g.Score, g.Counts)
	if g.Letter != "C" && g.Letter != "D" {
		t.Errorf("demo grades %s (%d), want C or D", g.Letter, g.Score)
	}
}

func TestSeedTellsAStory(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(filepath.Join(t.TempDir(), "demo.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := Seed(ctx, st); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	live := &model.Scan{ID: "live", Target: Target, StartedAt: now, FinishedAt: now, Ports: ports, Hosts: currentHosts()}
	if _, err := st.SaveScan(ctx, live); err != nil {
		t.Fatal(err)
	}
	changes, err := st.ListChanges(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	got := map[model.ChangeKind][]string{}
	for _, c := range changes {
		got[c.Kind] = append(got[c.Kind], c.DeviceID)
	}
	want := []struct {
		kind  model.ChangeKind
		octet int
	}{
		{model.DeviceLeft, tablet}, {model.PortClosed, printer},
		{model.DeviceReturned, tablet}, {model.PortOpened, camera},
		{model.DeviceJoined, stranger},
		{model.DeviceLeft, console}, {model.ServiceChanged, nas}, {model.IPChanged, laptop},
		{model.DeviceReturned, console}, {model.PortOpened, desktop},
	}
	for _, w := range want {
		if !slices.Contains(got[w.kind], "mac:"+macOf(w.octet)) {
			t.Errorf("missing %s for device %d", w.kind, w.octet)
		}
	}
	if len(changes) != len(want) {
		t.Errorf("%d changes, want %d: %v", len(changes), len(want), got)
	}
}

func TestSeedTrustsEveryoneButTheStranger(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := Seed(t.Context(), st); err != nil {
		t.Fatal(err)
	}
	devices, err := st.ListDevices(t.Context())
	if err != nil || len(devices) == 0 {
		t.Fatalf("%d devices, %v", len(devices), err)
	}
	for _, d := range devices {
		if want := d.Host.MAC != macOf(stranger); d.Trusted != want {
			t.Errorf("%s: trusted=%v, want %v", d.Host.IP, d.Trusted, want)
		}
	}
}
