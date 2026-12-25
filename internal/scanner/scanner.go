// Package scanner finds devices on a local IPv4 network and the TCP services
// they offer. It uses ordinary connect() calls, so it needs no root access.
//
// A scan has two phases. Discovery connects to a few common ports on every
// address: an accepted or a refused connection both prove that a host is up,
// and the attempts make the kernel resolve each address with ARP, so reading
// the ARP cache afterwards reveals hosts whose firewall drops everything. The
// service phase then probes the full port list on the hosts that were found.
package scanner

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"iter"
	"math"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sync/errgroup"
	"golang.org/x/time/rate"

	"github.com/6kCraze/lanlord/internal/model"
)

const (
	defaultConcurrency = 200
	maxConcurrency     = 512
	defaultRate        = 500 // new connections per second
	maxRate            = 5000
	// Slightly over one second, so a lost SYN gets its first retransmission.
	defaultTimeout = 1200 * time.Millisecond
	maxTimeout     = 30 * time.Second

	defaultIOTimeout = 2 * time.Second
	dnsTimeout       = time.Second
	minNameTime      = 1500 * time.Millisecond
	// Linux gives up on a silent neighbor after 8 seconds: a 5 second delay and
	// three requests one second apart.
	confirmTimeout = 10 * time.Second
	confirmPoll    = 500 * time.Millisecond
	// Hosts are scanned in small groups. One at a time would aim every worker
	// at a single fragile device; all at once would delay the first result.
	hostGroup = 16
)

// Scanner implements model.Scanner. Its fields are the only contact points
// with the operating system, so tests replace them to be deterministic.
type Scanner struct {
	dial       func(ctx context.Context, network, address string) (net.Conn, error)
	neighbors  func(ctx context.Context) (map[netip.Addr]neighbor, error)
	gateway    func(ctx context.Context) (netip.Addr, bool)
	localAddrs func() ([]localAddr, error)
	lookupAddr func(ctx context.Context, ip string) ([]string, error)
	// names asks devices what they are called until ctx ends. It may be nil.
	names     func(ctx context.Context, known func() []netip.Addr, found func(netip.Addr, string, int))
	ioTimeout time.Duration
}

var _ model.Scanner = (*Scanner)(nil)

// New returns a Scanner that uses the real network.
func New() *Scanner {
	return &Scanner{
		dial:       (&net.Dialer{KeepAlive: -1}).DialContext,
		neighbors:  systemNeighbors,
		names:      systemNames,
		gateway:    systemGateway,
		localAddrs: systemLocalAddrs,
		lookupAddr: net.DefaultResolver.LookupAddr,
		ioTimeout:  defaultIOTimeout,
	}
}

// Scan implements model.Scanner. Invalid options return an error without any
// event; after that the events start with EventStarted and end with
// EventFinished or EventFailed. emit is called while a lock is held, so a slow
// callback slows the scan down.
func (s *Scanner) Scan(ctx context.Context, opts model.ScanOptions, emit func(model.Event)) (*model.Scan, error) {
	prefix, err := ValidateTarget(opts.Target, opts.AllowPublic)
	if err != nil {
		return nil, err
	}
	ports := DefaultPorts
	if len(opts.Ports) > 0 {
		ports = opts.Ports
	}
	if ports, err = normalizePorts(ports); err != nil {
		return nil, err
	}

	started := time.Now().UTC()
	r := &run{
		Scanner: s,
		prefix:  prefix,
		ports:   ports,
		workers: withDefault(opts.Concurrency, defaultConcurrency, maxConcurrency),
		timeout: withDefault(opts.Timeout, defaultTimeout, maxTimeout),
		events:  &emitter{scanID: newScanID(started), emit: emit},
		hosts:   make(map[netip.Addr]*model.Host),
		reached: make(map[netip.Addr]bool),
		replied: make(map[netip.Addr]bool),
		names:   make(map[netip.Addr]announced),
		local:   make(map[netip.Addr]localAddr),
	}
	perSec := withDefault(opts.RatePerSec, defaultRate, maxRate)
	// A small burst keeps the traffic smooth for cheap routers.
	r.limiter = rate.NewLimiter(rate.Limit(perSec), max(1, perSec/20))

	r.events.send(model.Event{Type: model.EventStarted})
	hosts, err := r.scan(ctx)
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		r.events.send(model.Event{Type: model.EventFailed, Error: err.Error()})
		return nil, err
	}
	r.events.send(model.Event{Type: model.EventFinished, Done: len(hosts), Total: len(hosts)})
	return &model.Scan{
		ID:         r.events.scanID,
		Target:     targetString(prefix),
		StartedAt:  started,
		FinishedAt: time.Now().UTC(),
		Ports:      ports,
		Hosts:      hosts,
	}, nil
}

func withDefault[T int | time.Duration](v, def, limit T) T {
	if v <= 0 {
		return def
	}
	return min(v, limit)
}

// newScanID sorts by time and is safe in URLs and file names.
func newScanID(t time.Time) string {
	var b [4]byte
	rand.Read(b[:]) // documented never to fail
	return t.Format("20060102-150405-") + hex.EncodeToString(b[:])
}

// run is the state of one scan. Scanner itself stays immutable, which makes
// concurrent scans safe.
type run struct {
	*Scanner
	prefix  netip.Prefix
	ports   []int
	workers int
	timeout time.Duration
	limiter *rate.Limiter
	events  *emitter
	local   map[netip.Addr]localAddr // our own addresses inside the target

	mu    sync.Mutex
	hosts map[netip.Addr]*model.Host
	// reached holds addresses our packets were at least sent to.
	reached map[netip.Addr]bool
	// replied holds addresses that accepted or refused a connection.
	replied map[netip.Addr]bool
	names   map[netip.Addr]announced
}

// announced is a name a device gave itself; a higher rank is a better name.
type announced struct {
	name string
	rank int
}

func (r *run) scan(ctx context.Context) ([]model.Host, error) {
	locals, err := r.localAddrs()
	if err != nil {
		return nil, err
	}
	for _, l := range locals {
		if _, seen := r.local[l.addr]; !seen && r.prefix.Contains(l.addr) {
			r.local[l.addr] = l
		}
	}
	if err := r.discover(ctx); err != nil {
		return nil, err
	}
	if r.Scanner.names == nil || r.prefix.Addr().IsLoopback() {
		return r.scanServices(ctx)
	}
	return r.scanWithNames(ctx)
}

// scanWithNames collects names while the ports are being checked, so they cost
// no extra time unless the port scan is very short.
func (r *run) scanWithNames(ctx context.Context) ([]model.Host, error) {
	listenCtx, stop := context.WithCancel(ctx)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		r.Scanner.names(listenCtx, r.knownAddrs, r.announce)
	}()
	enough := time.After(minNameTime)
	hosts, err := r.scanServices(ctx)
	if err == nil {
		select {
		case <-enough:
		case <-ctx.Done():
		}
	}
	stop()
	<-finished
	for i := range hosts {
		addr, _ := netip.ParseAddr(hosts[i].IP)
		hosts[i].Hostname = r.bestName(addr, hosts[i].Hostname)
	}
	return hosts, err
}

func (r *run) knownAddrs() []netip.Addr {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Collect(mapKeys(r.hosts))
}

func (r *run) announce(from netip.Addr, name string, rank int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.hosts[from] != nil && rank > r.names[from].rank {
		r.names[from] = announced{name, rank}
	}
}

// bestName prefers what the device calls itself over DNS, and DNS over the
// technical Bonjour name.
func (r *run) bestName(addr netip.Addr, dns string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n := r.names[addr]; n.rank > nameHost || dns == "" {
		return n.name
	}
	return dns
}

func (r *run) discover(ctx context.Context) error {
	// This machine never appears in its own ARP cache, and is certainly up.
	for addr := range r.local {
		r.addHost(addr, 0)
	}

	addrs := slices.Collect(hostAddrs(r.prefix))
	ports := discoveryPorts
	if r.prefix.IsSingleIP() && len(r.ports) <= 256 {
		// For one address it is cheap to also try the ports the user cares
		// about, which finds a firewalled host with one unusual open port.
		ports, _ = normalizePorts(append(slices.Clone(ports), r.ports...))
	}
	total := len(addrs) * len(ports)
	var done atomic.Int64

	// Port by port, so each host gets its probes spread out over time.
	jobs := func(yield func(netip.AddrPort) bool) {
		for _, port := range ports {
			for _, a := range addrs {
				if !yield(netip.AddrPortFrom(a, uint16(port))) {
					return
				}
			}
		}
	}
	err := forEach(ctx, r.workers, jobs, func(ctx context.Context, ap netip.AddrPort) error {
		defer func() { r.events.progress("discovery", int(done.Add(1)), total) }()
		if r.hasHost(ap.Addr()) {
			return nil
		}
		conn, latency, err := r.connect(ctx, ap)
		if conn != nil {
			conn.Close()
		}
		if err == nil || hostAnswered(err) {
			r.addHost(ap.Addr(), latency)
			return nil
		}
		return fatal(ctx, err)
	})
	if err != nil {
		return err
	}
	if r.prefix.Addr().IsLoopback() {
		return nil // loopback has no ARP
	}

	table, err := r.confirmNeighbors(ctx)
	if err != nil {
		return err
	}
	if r.blocked(table) {
		return errBlocked
	}
	// A device that just changed address is briefly listed under both, and some
	// routers answer ARP for addresses nobody uses. So once a MAC has answered
	// us directly, silent entries with the same MAC are not further devices.
	answered := make(map[string]bool)
	for addr, n := range table {
		if r.hasHost(addr) {
			answered[n.mac] = true
		}
	}
	for _, addr := range slices.SortedFunc(mapKeys(table), netip.Addr.Compare) {
		if !isHostAddr(r.prefix, addr) || answered[table[addr].mac] && !r.hasHost(addr) {
			continue
		}
		r.addHost(addr, 0)
		if _, isSelf := r.local[addr]; !isSelf {
			r.setMAC(addr, table[addr].mac)
		}
	}
	return nil
}

// confirmNeighbors returns the neighbor table without devices that have left.
//
// A silent device, such as a sleeping phone or a firewalled PC, is known only
// from the table, which also remembers devices long gone. Sending to a doubtful
// entry makes the kernel ask for the address again, so we do that and give the
// device time to answer.
func (r *run) confirmNeighbors(ctx context.Context) (map[netip.Addr]neighbor, error) {
	deadline := time.Now().Add(confirmTimeout)
	// Being heard from once during the scan is enough. The kernel's own
	// confirmation can lapse while we wait for another device.
	confirmed := make(map[netip.Addr]neighbor)
	for {
		table, err := r.neighbors(ctx)
		if err != nil {
			// Without MACs every device would change identity, so the comparison
			// with the previous scan would be nonsense. Failing is more honest.
			return nil, fmt.Errorf("read neighbor table: %w", err)
		}
		var doubtful []netip.Addr
		for addr, n := range table {
			if n.recent || r.hasHost(addr) {
				confirmed[addr] = n
			} else if _, ok := confirmed[addr]; !ok && isHostAddr(r.prefix, addr) {
				doubtful = append(doubtful, addr)
			}
		}
		if len(doubtful) == 0 || time.Now().After(deadline) {
			return confirmed, nil
		}
		err = forEach(ctx, r.workers, slices.Values(doubtful), func(ctx context.Context, addr netip.Addr) error {
			conn, latency, err := r.connect(ctx, netip.AddrPortFrom(addr, uint16(discoveryPorts[0])))
			if conn != nil {
				conn.Close()
			}
			if err == nil || hostAnswered(err) {
				r.addHost(addr, latency)
				return nil
			}
			return fatal(ctx, err)
		})
		if err != nil {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(confirmPoll):
		}
	}
}

func mapKeys[K comparable, V any](m map[K]V) iter.Seq[K] {
	return func(yield func(K) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

func (r *run) hasHost(a netip.Addr) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.hosts[a] != nil
}

// addHost records a host once and announces it.
func (r *run) addHost(a netip.Addr, latency time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.hosts[a] != nil {
		return
	}
	h := &model.Host{
		IP:        a.String(),
		LatencyMS: math.Round(latency.Seconds()*1e5) / 100,
		Services:  []model.Service{},
	}
	r.hosts[a] = h
	if l, ok := r.local[a]; ok {
		describeMAC(h, l.mac)
	}
	r.events.host(model.EventHostFound, *h)
}

func (r *run) setMAC(a netip.Addr, mac string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	describeMAC(r.hosts[a], mac)
}

func describeMAC(h *model.Host, mac string) {
	h.MAC = mac
	h.RandomMAC = isRandomMAC(mac)
	h.Vendor = vendorFor(mac)
}

// hostJob collects the results for one host; the worker that finishes the
// last port completes the host.
type hostJob struct {
	addr      netip.Addr
	host      *model.Host
	remaining atomic.Int64
	mu        sync.Mutex
}

type portJob struct {
	*hostJob
	port int
}

func (r *run) scanServices(ctx context.Context) ([]model.Host, error) {
	gateway, _ := r.gateway(ctx) // cosmetic, so a failure is ignored
	addrs := slices.SortedFunc(mapKeys(r.hosts), netip.Addr.Compare)
	all := make([]*hostJob, len(addrs))
	for i, a := range addrs {
		all[i] = &hostJob{addr: a, host: r.hosts[a]}
		all[i].host.Gateway = a == gateway
		all[i].remaining.Store(int64(len(r.ports)))
	}
	total := len(all) * len(r.ports)
	var done atomic.Int64

	jobs := func(yield func(portJob) bool) {
		for group := range slices.Chunk(all, hostGroup) {
			for _, port := range r.ports {
				for _, h := range group {
					if !yield(portJob{h, port}) {
						return
					}
				}
			}
		}
	}
	p := &prober{ioTimeout: r.ioTimeout, dial: func(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
		conn, _, err := r.connect(ctx, ap)
		return conn, err
	}}
	err := forEach(ctx, r.workers, jobs, func(ctx context.Context, j portJob) error {
		ap := netip.AddrPortFrom(j.addr, uint16(j.port))
		conn, _, err := r.connect(ctx, ap)
		if err != nil {
			if err := fatal(ctx, err); err != nil {
				return err
			}
			if !hostAnswered(err) {
				j.mu.Lock()
				j.host.Unanswered = append(j.host.Unanswered, j.port)
				j.mu.Unlock()
			}
		} else {
			svc := p.identify(ctx, ap, conn)
			j.mu.Lock()
			j.host.Services = append(j.host.Services, svc)
			j.mu.Unlock()
		}
		if j.remaining.Add(-1) == 0 {
			r.finishHost(ctx, j.hostJob)
		}
		r.events.progress("services", int(done.Add(1)), total)
		return ctx.Err()
	})
	if err != nil {
		return nil, err
	}
	hosts := make([]model.Host, len(all))
	for i, j := range all {
		hosts[i] = *j.host
	}
	return hosts, nil
}

func (r *run) finishHost(ctx context.Context, j *hostJob) {
	j.host.Hostname = r.bestName(j.addr, r.hostname(ctx, j.addr))
	r.mu.Lock()
	j.host.Silent = !r.replied[j.addr]
	r.mu.Unlock()
	slices.Sort(j.host.Unanswered)
	if j.host.Silent {
		j.host.Unanswered = nil // implied
	}
	slices.SortFunc(j.host.Services, func(a, b model.Service) int { return a.Port - b.Port })
	if ctx.Err() == nil { // otherwise the details may be incomplete
		r.events.host(model.EventHostDone, *j.host)
	}
}

func (r *run) hostname(ctx context.Context, a netip.Addr) string {
	ctx, cancel := context.WithTimeout(ctx, dnsTimeout)
	defer cancel()
	if names, err := r.lookupAddr(ctx, a.String()); err == nil {
		for _, n := range names {
			if n = cleanHostname(n); n != "" {
				return n
			}
		}
	}
	if _, isSelf := r.local[a]; isSelf {
		name, _ := os.Hostname()
		return cleanHostname(name)
	}
	return ""
}

// connect is the only way the scanner opens connections, so the rate limit
// and timeout apply to discovery, port probes and identification alike.
func (r *run) connect(ctx context.Context, ap netip.AddrPort) (net.Conn, time.Duration, error) {
	if err := r.limiter.Wait(ctx); err != nil {
		if ctx.Err() == nil {
			// The limiter gives up early if the wait would pass the deadline.
			err = context.DeadlineExceeded
		}
		return nil, 0, &abortError{err}
	}
	dialCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	start := time.Now()
	conn, err := r.dial(dialCtx, "tcp4", ap.String())
	latency := time.Since(start)
	r.mu.Lock()
	if !errors.Is(err, syscall.EHOSTUNREACH) {
		r.reached[ap.Addr()] = true
	}
	if err == nil || hostAnswered(err) {
		r.replied[ap.Addr()] = true
	}
	r.mu.Unlock()
	return conn, latency, err
}

// errBlocked explains the usual cause. macOS refuses connections to the local
// network until the user allows them, and reports "no route to host", which is
// exactly what an absent device looks like.
var errBlocked = func() error {
	hint := "check this computer's firewall"
	if runtime.GOOS == "darwin" {
		hint = "open System Settings > Privacy & Security > Local Network, allow the app you run Lanlord from (such as Terminal), then restart that app"
	}
	return errors.New("this computer is blocking Lanlord from reaching the network, so a scan would wrongly look clean: " + hint)
}()

// blocked reports whether devices known to be here were all unreachable. One
// may refuse us, but not every one of them.
func (r *run) blocked(present map[netip.Addr]neighbor) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	others := 0
	for addr, n := range present {
		if _, self := r.local[addr]; self || !n.recent || !isHostAddr(r.prefix, addr) {
			continue
		}
		if r.reached[addr] {
			return false
		}
		others++
	}
	return others > 0
}

// hostAnswered reports whether a failed connect still proves a host is there:
// only a live TCP stack sends a reset.
func hostAnswered(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET)
}

// abortError marks an error that must end the scan.
type abortError struct{ err error }

func (e *abortError) Error() string { return e.err.Error() }
func (e *abortError) Unwrap() error { return e.err }

// fatal decides whether a connect error ends the scan. A closed or filtered
// port does not. Running out of file descriptors does: carrying on would
// report open ports as closed.
func fatal(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if abort, ok := errors.AsType[*abortError](err); ok {
		return abort.err
	}
	if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) {
		return fmt.Errorf("too many open files, lower the concurrency: %w", err)
	}
	return nil
}

// forEach runs work for every job with at most workers at a time, and stops
// at the first error or when ctx is cancelled. Jobs are generated lazily.
func forEach[T any](ctx context.Context, workers int, jobs iter.Seq[T], work func(context.Context, T) error) error {
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(workers)
	for job := range jobs {
		if gctx.Err() != nil {
			break
		}
		g.Go(func() error { return work(gctx, job) })
	}
	err := g.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// emitter serializes events and stamps them.
type emitter struct {
	scanID string
	emit   func(model.Event)

	mu       sync.Mutex
	phase    string
	lastDone int
}

func (e *emitter) send(ev model.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.sendLocked(ev)
}

func (e *emitter) sendLocked(ev model.Event) {
	if e.emit == nil {
		return
	}
	ev.ScanID = e.scanID
	ev.At = time.Now().UTC()
	e.emit(ev)
}

// host sends a copy, so the receiver may keep it while the scan goes on.
func (e *emitter) host(t model.EventType, h model.Host) {
	h.Services = append([]model.Service{}, h.Services...)
	e.send(model.Event{Type: t, Host: &h})
}

// progress reports about 100 steps per phase, never going backwards even when
// workers arrive out of order.
func (e *emitter) progress(phase string, done, total int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if phase != e.phase {
		e.phase, e.lastDone = phase, 0
	}
	if done <= e.lastDone || done < total && done-e.lastDone < max(1, total/100) {
		return
	}
	e.lastDone = done
	e.sendLocked(model.Event{Type: model.EventProgress, Phase: phase, Done: done, Total: total})
}
