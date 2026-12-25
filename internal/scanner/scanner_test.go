package scanner

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/time/rate"

	"github.com/6kCraze/lanlord/internal/model"
)

// fakeNet is an imaginary network. Dials never leave the machine: open ports
// lead to loopback listeners and everything else is an immediate error.
type fakeNet struct {
	open    map[string]string // "ip:port" to a loopback listener
	refuses map[string]bool   // hosts that reset connections to closed ports
	arp     map[netip.Addr]neighbor
	local   []localAddr
}

func (f *fakeNet) scanner() *Scanner {
	return &Scanner{
		dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			if real, ok := f.open[address]; ok {
				return new(net.Dialer).DialContext(ctx, network, real)
			}
			if host, _, _ := net.SplitHostPort(address); f.refuses[host] {
				return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
			}
			return nil, &net.OpError{Op: "dial", Err: syscall.EHOSTUNREACH}
		},
		neighbors:  func(context.Context) (map[netip.Addr]neighbor, error) { return f.arp, nil },
		gateway:    func(context.Context) (netip.Addr, bool) { return netip.MustParseAddr("192.168.1.1"), true },
		localAddrs: func() ([]localAddr, error) { return f.local, nil },
		lookupAddr: func(_ context.Context, ip string) ([]string, error) {
			if ip == "192.168.1.1" {
				return []string{"router.lan."}, nil
			}
			return nil, errors.New("not found")
		},
		ioTimeout: 200 * time.Millisecond,
	}
}

func TestScan(t *testing.T) {
	ssh := serve(t, greet("SSH-2.0-OpenSSH_9.6\r\n"))
	f := &fakeNet{
		open:    map[string]string{"192.168.1.1:22": ssh, "192.168.1.1:2222": ssh},
		refuses: map[string]bool{"192.168.1.1": true, "192.168.1.10": true},
		arp: map[netip.Addr]neighbor{
			netip.MustParseAddr("192.168.1.1"):   {"b8:27:eb:00:00:01", true},
			netip.MustParseAddr("192.168.1.9"):   {"da:a1:19:00:00:02", true}, // answers ARP only
			netip.MustParseAddr("192.168.1.255"): {"00:11:32:00:00:03", true}, // broadcast address
			netip.MustParseAddr("192.168.2.4"):   {"00:11:32:00:00:04", true}, // other network
		},
		local: []localAddr{
			{addr: netip.MustParseAddr("127.0.0.1")},
			{addr: netip.MustParseAddr("192.168.1.50"), mac: "3c:07:54:00:00:05"},
		},
	}
	var events []model.Event // no lock: -race proves that emit is serialized
	scan, err := f.scanner().Scan(t.Context(), model.ScanOptions{
		Target: "192.168.1.7/24", Ports: []int{2222, 22, 80, 22}, RatePerSec: maxRate,
	}, func(e model.Event) { events = append(events, e) })
	if err != nil {
		t.Fatal(err)
	}

	if scan.Target != "192.168.1.0/24" || !slices.Equal(scan.Ports, []int{22, 80, 2222}) {
		t.Errorf("target %q, ports %v", scan.Target, scan.Ports)
	}
	var ips []string
	for _, h := range scan.Hosts {
		ips = append(ips, h.IP)
		if h.Services == nil {
			t.Errorf("%s: nil services", h.IP)
		}
	}
	if want := []string{"192.168.1.1", "192.168.1.9", "192.168.1.10", "192.168.1.50"}; !slices.Equal(ips, want) {
		t.Fatalf("hosts %v, want %v", ips, want)
	}
	router, phone, quiet, self := scan.Hosts[0], scan.Hosts[1], scan.Hosts[2], scan.Hosts[3]
	if !router.Gateway || router.Hostname != "router.lan" || router.Vendor != "Raspberry Pi" || router.RandomMAC {
		t.Errorf("router: %+v", router)
	}
	if len(router.Services) != 2 || router.Services[0].Port != 22 || router.Services[1].Port != 2222 {
		t.Errorf("router services: %+v", router.Services)
	}
	if !phone.RandomMAC || phone.Vendor != "" || phone.Gateway {
		t.Errorf("phone: %+v", phone)
	}
	if router.Silent || !phone.Silent || quiet.Silent {
		t.Errorf("silent: router %v, phone %v, quiet %v", router.Silent, phone.Silent, quiet.Silent)
	}
	if quiet.MAC != "" || self.MAC != "3c:07:54:00:00:05" || self.Vendor != "Apple" {
		t.Errorf("quiet: %+v, self: %+v", quiet, self)
	}

	checkEvents(t, events, scan.ID)
	count := map[model.EventType]int{}
	for _, e := range events {
		count[e.Type]++
	}
	if count[model.EventHostFound] != 4 || count[model.EventHostDone] != 4 {
		t.Errorf("event counts %v", count)
	}
	if events[len(events)-1].Type != model.EventFinished {
		t.Errorf("last event %+v", events[len(events)-1])
	}
}

func checkEvents(t *testing.T, events []model.Event, scanID string) {
	t.Helper()
	if len(events) == 0 || events[0].Type != model.EventStarted {
		t.Fatalf("first event is not scan_started: %+v", events)
	}
	last := map[string]int{}
	for _, e := range events {
		if e.ScanID == "" || e.ScanID != scanID || e.At.IsZero() {
			t.Errorf("bad event %+v", e)
		}
		if e.Type == model.EventHostFound && (e.Host.Services == nil || len(e.Host.Services) != 0) {
			t.Errorf("host_found services: %v", e.Host.Services)
		}
		if e.Type == model.EventProgress {
			if e.Done <= last[e.Phase] || e.Done > e.Total {
				t.Errorf("progress %s %d/%d after %d", e.Phase, e.Done, e.Total, last[e.Phase])
			}
			last[e.Phase] = e.Done
		}
	}
}

// One pass through the real loopback interface and operating system calls.
func TestScanLoopback(t *testing.T) {
	addr := netip.MustParseAddrPort(serve(t, greet("SSH-2.0-OpenSSH_9.6\r\n")))
	scan, err := New().Scan(t.Context(), model.ScanOptions{Target: "127.0.0.1", Ports: []int{int(addr.Port())}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if scan.Target != "127.0.0.1" || len(scan.Hosts) != 1 || len(scan.Hosts[0].Services) != 1 {
		t.Fatalf("got %+v", scan)
	}
	if h := scan.Hosts[0]; h.Services[0].Name != "ssh" || h.MAC != "" || h.DeviceID() != "ip:127.0.0.1" {
		t.Errorf("got %+v", h)
	}
}

func TestScanFindsHostByRequestedPort(t *testing.T) {
	f := &fakeNet{open: map[string]string{"192.168.1.5:40000": serve(t, greet("hi\n"))}}
	scan, err := f.scanner().Scan(t.Context(), model.ScanOptions{Target: "192.168.1.5", Ports: []int{40000}}, nil)
	if err != nil || len(scan.Hosts) != 1 || len(scan.Hosts[0].Services) != 1 {
		t.Fatalf("got %+v, %v", scan, err)
	}
}

func TestScanEmptyNetwork(t *testing.T) {
	scan, err := (&fakeNet{}).scanner().Scan(t.Context(), model.ScanOptions{Target: "192.168.1.0/30"}, nil)
	if err != nil || scan.Hosts == nil || len(scan.Hosts) != 0 {
		t.Fatalf("got %+v, %v", scan, err)
	}
}

func TestScanInvalidOptionsEmitNothing(t *testing.T) {
	for _, opts := range []model.ScanOptions{
		{Target: "8.8.8.8"}, {Target: "nope"}, {Target: "10.0.0.1", Ports: []int{70000}},
	} {
		scan, err := (&fakeNet{}).scanner().Scan(t.Context(), opts, func(e model.Event) { t.Errorf("event %+v", e) })
		if err == nil || scan != nil {
			t.Errorf("%+v: got %v, %v", opts, scan, err)
		}
	}
}

func TestScanCancelled(t *testing.T) {
	block := func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	silent := serve(t, greet(""))
	tests := []struct {
		name  string
		setup func(*Scanner)
	}{
		{"during discovery", func(s *Scanner) { s.dial = block }},
		{"while reading a banner", func(s *Scanner) {
			s.ioTimeout = time.Minute
			s.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, network, silent)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := (&fakeNet{}).scanner()
			tt.setup(s)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			time.AfterFunc(200*time.Millisecond, cancel)
			var last model.Event
			start := time.Now()
			scan, err := s.Scan(ctx, model.ScanOptions{Target: "192.168.1.0/28", Ports: []int{22}, RatePerSec: maxRate, Timeout: maxTimeout},
				func(e model.Event) { last = e })
			if err != context.Canceled || scan != nil {
				t.Errorf("got %v, %v", scan, err)
			}
			if last.Type != model.EventFailed || last.Error == "" {
				t.Errorf("last event %+v", last)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("cancellation took %v", d)
			}
		})
	}
}

func TestScanDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	// One connection per second cannot finish in time, so the limiter gives up.
	_, err := (&fakeNet{}).scanner().Scan(ctx, model.ScanOptions{Target: "192.168.1.0/24", RatePerSec: 1}, nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v", err)
	}
}

func TestScanFailsRatherThanMislead(t *testing.T) {
	noFDs := (&fakeNet{}).scanner()
	noFDs.dial = func(context.Context, string, string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Err: syscall.EMFILE}
	}
	noARP := (&fakeNet{}).scanner()
	noARP.neighbors = func(context.Context) (map[netip.Addr]neighbor, error) { return nil, errors.New("denied") }
	for name, s := range map[string]*Scanner{"descriptors": noFDs, "neighbors": noARP} {
		var last model.Event
		scan, err := s.Scan(t.Context(), model.ScanOptions{Target: "192.168.1.0/29"}, func(e model.Event) { last = e })
		if err == nil || scan != nil || last.Type != model.EventFailed {
			t.Errorf("%s: scan %v, err %v, last event %+v", name, scan, err, last)
		}
	}
}

func TestConcurrencyIsBounded(t *testing.T) {
	var now, peak atomic.Int64
	s := (&fakeNet{}).scanner()
	s.dial = func(context.Context, string, string) (net.Conn, error) {
		n := now.Add(1)
		defer now.Add(-1)
		for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		time.Sleep(time.Millisecond)
		return nil, syscall.ECONNREFUSED
	}
	opts := model.ScanOptions{Target: "192.168.1.0/28", Ports: []int{1, 2, 3}, Concurrency: 4, RatePerSec: maxRate}
	if _, err := s.Scan(t.Context(), opts, nil); err != nil {
		t.Fatal(err)
	}
	if p := peak.Load(); p > 4 {
		t.Errorf("%d simultaneous dials, limit is 4", p)
	}
}

func TestRateLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &run{Scanner: (&fakeNet{}).scanner(), timeout: time.Second, limiter: rate.NewLimiter(10, 1)}
		start := time.Now()
		for range 21 {
			r.connect(t.Context(), netip.MustParseAddrPort("192.168.1.2:80"))
		}
		if d := time.Since(start); d < 1990*time.Millisecond || d > 2100*time.Millisecond {
			t.Errorf("21 connections at 10 per second took %v, want 2s", d)
		}
	})
}

// Found in the test lab: a device that had left stayed in the ARP cache, so
// its departure was missed.
func TestStaleNeighbors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gone, asleep := netip.MustParseAddr("192.168.1.9"), netip.MustParseAddr("192.168.1.10")
		// Heard from at first, but its confirmation lapses while we wait.
		lapses := netip.MustParseAddr("192.168.1.11")
		start := time.Now()
		s := (&fakeNet{}).scanner()
		s.dial = func(context.Context, string, string) (net.Conn, error) { return nil, context.DeadlineExceeded }
		s.neighbors = func(context.Context) (map[netip.Addr]neighbor, error) {
			return map[netip.Addr]neighbor{
				gone:   {"b8:27:eb:00:00:09", false},
				asleep: {"b8:27:eb:00:00:10", time.Since(start) > 3*time.Second},
				lapses: {"b8:27:eb:00:00:11", time.Since(start) < 2*time.Second},
			}, nil
		}
		scan, err := s.Scan(t.Context(), model.ScanOptions{Target: "192.168.1.8/29", Ports: []int{22}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(scan.Hosts) != 2 || scan.Hosts[0].IP != asleep.String() || scan.Hosts[1].IP != lapses.String() || scan.Hosts[1].MAC == "" {
			t.Errorf("hosts %+v, want only the two devices that are present", scan.Hosts)
		}
	})
}

// Found on a real network: macOS blocked every connection, and the empty
// result was graded A.
func TestBlockedByThisComputer(t *testing.T) {
	arp := map[netip.Addr]neighbor{
		netip.MustParseAddr("192.168.1.9"):  {"b8:27:eb:00:00:09", true},
		netip.MustParseAddr("192.168.1.10"): {"b8:27:eb:00:00:10", true},
	}
	opts := model.ScanOptions{Target: "192.168.1.8/29", Ports: []int{22}}
	if _, err := (&fakeNet{arp: arp}).scanner().Scan(t.Context(), opts, nil); !errors.Is(err, errBlocked) {
		t.Errorf("all unreachable: got %v", err)
	}
	one := &fakeNet{arp: arp, refuses: map[string]bool{"192.168.1.9": true}}
	if _, err := one.scanner().Scan(t.Context(), opts, nil); err != nil {
		t.Errorf("one device answered: got %v", err)
	}
	if _, err := (&fakeNet{}).scanner().Scan(t.Context(), opts, nil); err != nil {
		t.Errorf("nobody home: got %v", err)
	}
}

// Found in the test lab: after changing address, a device was listed twice.
func TestSameMACAtTwoAddresses(t *testing.T) {
	const mac = "b8:27:eb:00:00:09"
	f := &fakeNet{
		refuses: map[string]bool{"192.168.1.10": true, "192.168.1.11": true},
		arp: map[netip.Addr]neighbor{
			netip.MustParseAddr("192.168.1.9"):  {mac, true}, // silent leftover
			netip.MustParseAddr("192.168.1.10"): {mac, true},
			netip.MustParseAddr("192.168.1.11"): {mac, true}, // a genuine second address
		},
	}
	scan, err := f.scanner().Scan(t.Context(), model.ScanOptions{Target: "192.168.1.8/29", Ports: []int{22}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(scan.Hosts) != 2 || scan.Hosts[0].IP != "192.168.1.10" || scan.Hosts[1].IP != "192.168.1.11" {
		t.Errorf("hosts %+v", scan.Hosts)
	}
}

// Found on a real network: a phone fell asleep halfway through a scan.
func TestUnansweredPorts(t *testing.T) {
	s := (&fakeNet{}).scanner()
	s.dial = func(_ context.Context, _, address string) (net.Conn, error) {
		if address == "192.168.1.9:443" || address == "192.168.1.9:22" {
			return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
		}
		return nil, context.DeadlineExceeded
	}
	scan, err := s.Scan(t.Context(), model.ScanOptions{Target: "192.168.1.9", Ports: []int{8080, 22, 80}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := scan.Hosts[0]
	if h.Silent || !slices.Equal(h.Unanswered, []int{80, 8080}) || h.Unknown(22) || !h.Unknown(80) {
		t.Errorf("got %+v", h)
	}
}
