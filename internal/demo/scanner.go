package demo

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/6kCraze/lanlord/internal/model"
)

const (
	// scanLength is long enough to watch the live view fill in, and short
	// enough not to bore anyone.
	scanLength      = 8 * time.Second
	discoveryLength = 3 * time.Second

	addresses     = 254 // usable addresses in a /24
	discoverySize = 16  // addresses covered by each discovery progress step
)

type scanner struct {
	runs atomic.Int64
}

// NewScanner returns a scanner that replays the fictional network. It opens no
// sockets.
func NewScanner() model.Scanner { return &scanner{} }

func (s *scanner) Scan(ctx context.Context, opts model.ScanOptions, emit func(model.Event)) (*model.Scan, error) {
	id := fmt.Sprintf("demo-live-%d", s.runs.Add(1))
	send := func(e model.Event) {
		if emit != nil {
			e.ScanID, e.At = id, time.Now().UTC()
			emit(e)
		}
	}
	scan, err := replay(ctx, id, opts, send)
	if err != nil {
		send(model.Event{Type: model.EventFailed, Error: err.Error()})
		return nil, err
	}
	n := len(scan.Hosts)
	send(model.Event{Type: model.EventFinished, Phase: "services", Done: n, Total: n})
	return scan, nil
}

func replay(ctx context.Context, id string, opts model.ScanOptions, send func(model.Event)) (*model.Scan, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Answering for some other network would present invented devices as if
	// they were found there.
	if !isDemoTarget(opts.Target) {
		return nil, fmt.Errorf("demo mode only knows the fictional network %s", Target)
	}
	hosts := currentHosts()
	probed := slices.Clone(ports)
	if len(opts.Ports) > 0 {
		probed = slices.Clone(opts.Ports)
		slices.Sort(probed)
		probed = slices.Compact(probed)
		for i := range hosts {
			hosts[i].Services = slices.DeleteFunc(hosts[i].Services, func(s model.Service) bool {
				return !slices.Contains(probed, s.Port)
			})
		}
	}

	started := time.Now().UTC()
	send(model.Event{Type: model.EventStarted, Phase: "discovery", Total: addresses})

	steps := (addresses + discoverySize - 1) / discoverySize
	next := 0
	for i := range steps {
		if err := sleep(ctx, discoveryLength/time.Duration(steps)); err != nil {
			return nil, err
		}
		done := min((i+1)*discoverySize, addresses)
		for next < len(hosts) && lastOctet(hosts[next].IP) <= done {
			found := hosts[next]
			found.Services = []model.Service{}
			send(model.Event{Type: model.EventHostFound, Phase: "discovery", Done: done, Total: addresses, Host: &found})
			next++
		}
		send(model.Event{Type: model.EventProgress, Phase: "discovery", Done: done, Total: addresses})
	}

	// Hosts with more open ports take longer, as they do in a real scan where
	// every open port means another banner to wait for.
	units := 0
	for _, h := range hosts {
		units += 1 + len(h.Services)
	}
	unit := (scanLength - discoveryLength) / time.Duration(units)
	for i, h := range hosts {
		if err := sleep(ctx, unit*time.Duration(1+len(h.Services))); err != nil {
			return nil, err
		}
		h.Services = append([]model.Service{}, h.Services...)
		send(model.Event{Type: model.EventHostDone, Phase: "services", Done: i + 1, Total: len(hosts), Host: &h})
		send(model.Event{Type: model.EventProgress, Phase: "services", Done: i + 1, Total: len(hosts)})
	}

	return &model.Scan{
		ID: id, Target: Target,
		StartedAt: started, FinishedAt: time.Now().UTC(),
		Ports: probed, Hosts: hosts,
	}, nil
}

func isDemoTarget(target string) bool {
	if target == "" {
		return true
	}
	p, err := netip.ParsePrefix(target)
	return err == nil && p.Masked().String() == Target
}

func lastOctet(ip string) int {
	b := netip.MustParseAddr(ip).As4()
	return int(b[3])
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
