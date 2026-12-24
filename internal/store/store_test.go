package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/6kCraze/lanlord/internal/model"
)

const (
	network = "10.0.0.0/24"
	macA    = "aa:00:00:00:00:01"
	macB    = "aa:00:00:00:00:02"
)

var start = time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.UTC)

func open(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func host(ip, mac string, ports ...int) model.Host {
	h := model.Host{IP: ip, MAC: mac, Services: []model.Service{}}
	for _, p := range ports {
		h.Services = append(h.Services, model.Service{Port: p, Protocol: "tcp", State: model.StateOpen, Name: "x"})
	}
	return h
}

// scanAt builds the n-th scan, one hour after the one before it.
func scanAt(n int, target string, hosts ...model.Host) *model.Scan {
	at := start.Add(time.Duration(n) * time.Hour)
	return &model.Scan{
		ID: fmt.Sprintf("scan-%d", n), Target: target,
		StartedAt: at, FinishedAt: at.Add(time.Minute),
		Ports: []int{22, 80}, Hosts: append([]model.Host{}, hosts...),
	}
}

// save stores a scan and returns its changes as "kind device-id".
func save(t *testing.T, s *Store, scan *model.Scan) []string {
	t.Helper()
	changes, err := s.SaveScan(t.Context(), scan)
	if err != nil {
		t.Fatal(err)
	}
	if changes == nil {
		t.Fatal("changes must not be nil")
	}
	var got []string
	for _, c := range changes {
		got = append(got, string(c.Kind)+" "+c.DeviceID)
	}
	return got
}

func expect(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("got changes %q, want %q", got, want)
	}
}

func device(t *testing.T, s *Store, id string) *model.Device {
	t.Helper()
	d, err := s.GetDevice(t.Context(), id)
	if err != nil {
		t.Fatalf("%s: %v", id, err)
	}
	return d
}

func label(t *testing.T, s *Store, id, text string) {
	t.Helper()
	if err := s.UpdateDevice(t.Context(), id, text, true); err != nil {
		t.Fatal(err)
	}
}

func TestEmptyStore(t *testing.T) {
	s, ctx := open(t, ":memory:"), t.Context()
	scans, err1 := s.ListScans(ctx, 10)
	devices, err2 := s.ListDevices(ctx)
	changes, err3 := s.ListChanges(ctx, 10)
	if err := errors.Join(err1, err2, err3); err != nil {
		t.Fatal(err)
	}
	if scans == nil || devices == nil || changes == nil {
		t.Error("lists must not be nil")
	}
	_, err1 = s.LatestScan(ctx)
	_, err2 = s.GetScan(ctx, "nope")
	_, err3 = s.GetDevice(ctx, "nope")
	for _, err := range []error{err1, err2, err3, s.UpdateDevice(ctx, "nope", "x", true)} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("got %v, want ErrNotFound", err)
		}
	}
}

func TestJoinLeaveReturn(t *testing.T) {
	s, id := open(t, ":memory:"), "mac:"+macB
	expect(t, save(t, s, scanAt(0, network, host("10.0.0.1", macA)))) // baseline
	expect(t, save(t, s, scanAt(1, network, host("10.0.0.1", macA), host("10.0.0.2", macB, 22))), "device_joined "+id)
	label(t, s, id, "Laptop")
	expect(t, save(t, s, scanAt(2, network, host("10.0.0.1", macA))), "device_left "+id)
	if d := device(t, s, id); d.Online || !d.LastSeen.Equal(scanAt(1, network).FinishedAt) {
		t.Errorf("after leaving: %+v", d)
	}
	expect(t, save(t, s, scanAt(3, network, host("10.0.0.1", macA), host("10.0.0.9", macB))), "device_returned "+id)
	d := device(t, s, id)
	if !d.Online || d.Label != "Laptop" || !d.Trusted || d.Host.IP != "10.0.0.9" ||
		!d.FirstSeen.Equal(scanAt(1, network).FinishedAt) || !d.LastSeen.Equal(scanAt(3, network).FinishedAt) {
		t.Errorf("after returning: %+v", d)
	}

	changes, err := s.ListChanges(t.Context(), 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 2 || changes[0].Kind != model.DeviceReturned || changes[1].Kind != model.DeviceLeft {
		t.Errorf("want the two newest changes, newest first: %+v", changes)
	}
	scans, err := s.ListScans(t.Context(), 0)
	if err != nil || len(scans) != 4 || scans[0].ID != "scan-3" {
		t.Errorf("want all scans newest first: %v %+v", err, scans)
	}
}

func TestPersistenceAndRoundTrip(t *testing.T) {
	// Characters that are special in a URL must survive in the path.
	path := filepath.Join(t.TempDir(), "odd ?#% dir", "lanlord.db")
	s := open(t, path)
	scan := scanAt(0, network, host("10.0.0.1", macA, 22))
	scan.StartedAt = scan.StartedAt.In(time.FixedZone("EST", -5*3600))
	save(t, s, scan)
	changes, err := s.SaveScan(t.Context(), scanAt(1, network))
	if err != nil {
		t.Fatal(err)
	}
	label(t, s, "mac:"+macA, "Router")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s = open(t, path)
	got, err := s.GetScan(t.Context(), scan.ID)
	if err != nil {
		t.Fatal(err)
	}
	if want := scanAt(0, network, host("10.0.0.1", macA, 22)); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if d := device(t, s, "mac:"+macA); d.Label != "Router" || !d.Trusted {
		t.Errorf("device lost data: %+v", d)
	}
	listed, err := s.ListChanges(t.Context(), 0)
	if err != nil || !reflect.DeepEqual(listed, changes) {
		t.Errorf("err %v\ngot  %+v\nwant %+v", err, listed, changes)
	}
	latest, err := s.LatestScan(t.Context())
	if err != nil || latest.ID != "scan-1" || latest.Hosts == nil {
		t.Errorf("latest: %v %+v", err, latest)
	}
}

func TestIdentityUpgrade(t *testing.T) {
	s, ipID, macID := open(t, ":memory:"), "ip:10.0.0.1", "mac:"+macA
	save(t, s, scanAt(0, network))
	expect(t, save(t, s, scanAt(1, network, host("10.0.0.1", ""))), "device_joined "+ipID)
	label(t, s, ipID, "Printer")
	expect(t, save(t, s, scanAt(2, network, host("10.0.0.1", macA, 80))), "port_opened "+macID)

	if _, err := s.GetDevice(t.Context(), ipID); !errors.Is(err, ErrNotFound) {
		t.Errorf("old record should be gone, got %v", err)
	}
	d := device(t, s, macID)
	if d.Label != "Printer" || !d.Trusted || !d.FirstSeen.Equal(scanAt(1, network).FinishedAt) {
		t.Errorf("user data lost: %+v", d)
	}
	changes, err := s.ListChanges(t.Context(), 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range changes {
		if c.DeviceID != macID {
			t.Errorf("history not moved: %+v", c)
		}
	}
}

func TestIdentityUpgradeMergesWithExistingDevice(t *testing.T) {
	for _, tt := range []struct{ macLabel, want string }{{"Desk PC", "Desk PC"}, {"", "By address"}} {
		s, macID := open(t, ":memory:"), "mac:"+macA
		save(t, s, scanAt(0, network, host("10.0.0.1", macA)))
		if err := s.UpdateDevice(t.Context(), macID, tt.macLabel, false); err != nil {
			t.Fatal(err)
		}
		save(t, s, scanAt(1, network))
		save(t, s, scanAt(2, network, host("10.0.0.1", ""))) // absent before, so not recognizable
		label(t, s, "ip:10.0.0.1", "By address")
		expect(t, save(t, s, scanAt(3, network, host("10.0.0.1", macA))))
		d := device(t, s, macID)
		if d.Label != tt.want || d.Trusted || !d.FirstSeen.Equal(scanAt(0, network).FinishedAt) {
			t.Errorf("merged device: %+v", d)
		}
		if all, _ := s.ListDevices(t.Context()); len(all) != 1 {
			t.Errorf("want one device, got %+v", all)
		}
	}
}

func TestRepeatedMACLookupFailure(t *testing.T) {
	s, id := open(t, ":memory:"), "mac:"+macA
	save(t, s, scanAt(0, network, host("10.0.0.1", macA)))
	label(t, s, id, "NAS")
	expect(t, save(t, s, scanAt(1, network, host("10.0.0.1", ""))))
	expect(t, save(t, s, scanAt(2, network, host("10.0.0.1", "", 80))), "port_opened "+id)
	if d := device(t, s, id); !d.Online || d.Label != "NAS" || d.Host.MAC != macA || len(d.Host.Services) != 1 {
		t.Errorf("identity lost: %+v", d)
	}
	// The raw observation is kept honest: no MAC was seen in that scan.
	if raw, err := s.GetScan(t.Context(), "scan-2"); err != nil || raw.Hosts[0].MAC != "" {
		t.Errorf("stored scan was altered: %v %+v", err, raw)
	}
	// Moving straight after a failure is still recognized as the same device.
	expect(t, save(t, s, scanAt(3, network, host("10.0.0.7", macA))), "ip_changed "+id, "port_closed "+id)
}

func TestTargetsAreIndependent(t *testing.T) {
	s, a, b := open(t, ":memory:"), "mac:"+macA, "mac:"+macB
	save(t, s, scanAt(0, network, host("10.0.0.1", macA)))
	expect(t, save(t, s, scanAt(1, "10.0.1.0/24", host("10.0.1.1", macB)))) // its own baseline
	if !device(t, s, a).Online {
		t.Error("scanning another network must not take a device offline")
	}

	// A narrower scan takes part in the device's state when it covers it.
	save(t, s, scanAt(2, "10.0.0.1", host("10.0.0.1", macA)))
	expect(t, save(t, s, scanAt(3, "10.0.0.1/32")), "device_left "+a) // same target, other spelling
	if device(t, s, a).Online || !device(t, s, b).Online {
		t.Error("only the scanned device should be offline")
	}

	// Now at .9, so a scan of only .1 knows nothing about it.
	save(t, s, scanAt(4, network, host("10.0.0.9", macA)))
	save(t, s, scanAt(5, "10.0.0.1"))
	if !device(t, s, a).Online {
		t.Error("scan that did not cover the device took it offline")
	}
}

func TestOneMACOnSeveralAddresses(t *testing.T) {
	s := open(t, ":memory:")
	save(t, s, scanAt(0, network, host("10.0.0.1", macA), host("10.0.0.2", macA)))
	expect(t, save(t, s, scanAt(1, network, host("10.0.0.1", macA), host("10.0.0.2", macA))))
	if all, err := s.ListDevices(t.Context()); err != nil || len(all) != 1 || all[0].Host.IP != "10.0.0.1" {
		t.Errorf("err %v, devices %+v", err, all)
	}
}

func TestRollback(t *testing.T) {
	s := open(t, ":memory:")
	save(t, s, scanAt(0, network, host("10.0.0.1", macA)))

	duplicateID := scanAt(0, network, host("10.0.0.2", macB))
	// Fails late, after the scan row and first device are already written.
	duplicateIP := scanAt(1, network, host("10.0.0.2", macB), host("10.0.0.2", "aa:00:00:00:00:03"))
	for _, scan := range []*model.Scan{duplicateID, duplicateIP, {}, nil} {
		if _, err := s.SaveScan(t.Context(), scan); err == nil {
			t.Errorf("expected an error for %+v", scan)
		}
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.SaveScan(cancelled, scanAt(2, network)); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, want context.Canceled", err)
	}

	scans, _ := s.ListScans(t.Context(), 0)
	devices, _ := s.ListDevices(t.Context())
	changes, _ := s.ListChanges(t.Context(), 0)
	if len(scans) != 1 || len(devices) != 1 || len(changes) != 0 || !devices[0].Online {
		t.Errorf("failed save left data behind: %d scans, %+v, %+v", len(scans), devices, changes)
	}
}

func TestLabelCleaning(t *testing.T) {
	s, id := open(t, ":memory:"), "mac:"+macA
	save(t, s, scanAt(0, network, host("10.0.0.1", macA)))
	for _, tt := range []struct{ in, want string }{
		{"  TV  ", "TV"},
		{"\x1b[31mred\x00\n\u009b", "[31mred"},
		{"safe\u202egnp", "safegnp"},
		{"bad\xffbyte", "badbyte"},
		{strings.Repeat("é", 70), strings.Repeat("é", 64)},
		{strings.Repeat("a", 63) + "  b", strings.Repeat("a", 63)},
		{"'; DROP TABLE devices; --", "'; DROP TABLE devices; --"},
		{"", ""},
	} {
		label(t, s, id, tt.in)
		if got := device(t, s, id).Label; got != tt.want {
			t.Errorf("label %q: got %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestPermissions(t *testing.T) {
	mode := func(path string) os.FileMode {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info.Mode().Perm()
	}
	dir := filepath.Join(t.TempDir(), "data")
	path := filepath.Join(dir, "lanlord.db")
	s := open(t, path)
	save(t, s, scanAt(0, network))
	if got := mode(dir); got != 0o700 {
		t.Errorf("directory mode %o", got)
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if got := mode(path + suffix); got != 0o600 {
			t.Errorf("database%s mode %o", suffix, got)
		}
	}
	s.Close()
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	open(t, path)
	if got := mode(path); got != 0o600 {
		t.Errorf("reopened database mode %o", got)
	}
}

func TestPragmasAndVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lanlord.db")
	s := open(t, path)
	for pragma, want := range map[string]string{
		"journal_mode": "wal", "foreign_keys": "1", "busy_timeout": "5000", "user_version": fmt.Sprint(len(migrations)),
	} {
		var got string
		if err := s.db.QueryRow("PRAGMA " + pragma).Scan(&got); err != nil || got != want {
			t.Errorf("%s = %q (%v), want %q", pragma, got, err, want)
		}
	}
	if _, err := s.db.Exec("PRAGMA user_version = 999"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := Open(path); err == nil {
		t.Error("a database from a newer version must be refused")
	}
	if _, err := Open(""); err == nil {
		t.Error("an empty path must be refused")
	}
}

// Two stores on one file stand in for two processes; the goroutines stand in
// for the web server and the scanner.
func TestConcurrency(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lanlord.db")
	stores := []*Store{open(t, path), open(t, path)}
	ctx, id := t.Context(), "mac:"+macA
	save(t, stores[0], scanAt(0, network, host("10.0.0.1", macA)))

	const writers, each = 4, 15
	var wg sync.WaitGroup
	for w := range writers {
		s := stores[w%2]
		wg.Go(func() {
			for i := range each {
				if _, err := s.SaveScan(ctx, scanAt(1+w*each+i, network, host("10.0.0.1", macA, 22))); err != nil {
					t.Error(err)
				}
			}
		})
		wg.Go(func() {
			for range each {
				_, err1 := s.ListScans(ctx, 5)
				_, err2 := s.ListDevices(ctx)
				_, err3 := s.ListChanges(ctx, 5)
				if err := errors.Join(err1, err2, err3, s.UpdateDevice(ctx, id, "Mine", true)); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()

	scans, err := stores[0].ListScans(ctx, 0)
	if err != nil || len(scans) != 1+writers*each {
		t.Errorf("got %d scans, %v", len(scans), err)
	}
	// Port 22 opened once. A lost race would report it more than once.
	if changes, _ := stores[1].ListChanges(ctx, 0); len(changes) != 1 {
		t.Errorf("got %d changes, want 1", len(changes))
	}
	if d := device(t, stores[0], id); d.Label != "Mine" {
		t.Errorf("label lost: %+v", d)
	}
}

func TestMemoryConcurrency(t *testing.T) {
	s := open(t, ":memory:")
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			if _, err := s.SaveScan(t.Context(), scanAt(i, network)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if scans, err := s.ListScans(t.Context(), 0); err != nil || len(scans) != 20 {
		t.Errorf("got %d scans, %v", len(scans), err)
	}
}
