package demo

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/6kCraze/lanlord/internal/model"
	"github.com/6kCraze/lanlord/internal/store"
)

// Seed fills an empty store with the past week of the fictional network.
func Seed(ctx context.Context, st *store.Store) error {
	for _, scan := range history(time.Now()) {
		if _, err := st.SaveScan(ctx, scan); err != nil {
			return fmt.Errorf("seed demo scan %s: %w", scan.ID, err)
		}
	}
	// The household has vetted its own devices, so the stranger stands out.
	devices, err := st.ListDevices(ctx)
	if err != nil {
		return fmt.Errorf("list demo devices: %w", err)
	}
	for _, d := range devices {
		if d.Host.MAC == macOf(stranger) {
			continue
		}
		if err := st.UpdateDevice(ctx, d.ID, d.Label, true); err != nil {
			return fmt.Errorf("trust demo device %s: %w", d.ID, err)
		}
	}
	return nil
}

// history returns the past scans, oldest first, ending before now.
func history(now time.Time) []*model.Scan {
	scans := make([]*model.Scan, 0, len(timeline))
	hosts := currentHosts()
	for i, p := range timeline {
		hosts = p.undo(cloneHosts(hosts))
		sortHosts(hosts)
		start := now.Add(-p.ago).UTC().Truncate(time.Second)
		scans = append(scans, &model.Scan{
			ID:         fmt.Sprintf("demo-past-%d", len(timeline)-i),
			Target:     Target,
			StartedAt:  start,
			FinishedAt: start.Add(scanLength),
			Ports:      slices.Clone(ports),
			Hosts:      hosts,
		})
	}
	slices.Reverse(scans)
	return scans
}

// at finds a device by its MAC, which unlike its IP never changes here.
func at(hosts []model.Host, octet int) *model.Host {
	for i := range hosts {
		if hosts[i].MAC == macOf(octet) {
			return &hosts[i]
		}
	}
	panic(fmt.Sprintf("demo: no device %d in timeline", octet)) // a typo in the fixed data above
}

func remove(hosts []model.Host, octet int) []model.Host {
	return slices.DeleteFunc(hosts, func(h model.Host) bool { return h.MAC == macOf(octet) })
}

func dropPort(hosts []model.Host, octet, port int) {
	h := at(hosts, octet)
	h.Services = slices.DeleteFunc(h.Services, func(s model.Service) bool { return s.Port == port })
}

func cloneHosts(hosts []model.Host) []model.Host {
	out := slices.Clone(hosts)
	for i := range out {
		out[i].Services = append([]model.Service{}, out[i].Services...)
	}
	return out
}

func sortHosts(hosts []model.Host) {
	slices.SortFunc(hosts, func(a, b model.Host) int {
		return netip.MustParseAddr(a.IP).Compare(netip.MustParseAddr(b.IP))
	})
}
