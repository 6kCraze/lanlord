// Package diff works out what changed on a network between two scans.
// It is pure: no clock, no I/O, and the same input always gives the same
// output in the same order.
package diff

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode"

	"github.com/6kCraze/lanlord/internal/model"
)

const maxNameRunes = 64

// Pair is one device seen in both scans.
type Pair struct {
	Prev, Cur model.Host
}

// ID returns the stronger identity of the two sightings. A MAC address
// follows the hardware, while an IP address can be handed to another device.
func (p Pair) ID() string {
	if p.Cur.MAC == "" {
		return p.Prev.DeviceID()
	}
	return p.Cur.DeviceID()
}

// Pairs lists the devices present in both host lists, in cur order. It is
// exported so the store merges identities by exactly the rule used to report
// changes; two copies of the rule could drift apart.
func Pairs(prev, cur []model.Host) []Pair {
	var pairs []Pair
	for i, j := range match(prev, cur) {
		if j >= 0 {
			pairs = append(pairs, Pair{prev[j], cur[i]})
		}
	}
	return pairs
}

// match returns, for each host in cur, the index of the same device in prev,
// or -1. The most certain evidence is used first, so that a weak match never
// takes a host that a strong match needs.
func match(prev, cur []model.Host) []int {
	result := make([]int, len(cur))
	for i := range result {
		result[i] = -1
	}
	used := make([]bool, len(prev))

	pass := func(key func(model.Host) string, allowed func(p, c model.Host) bool) {
		waiting := map[string][]int{}
		for j, h := range prev {
			if !used[j] {
				waiting[key(h)] = append(waiting[key(h)], j)
			}
		}
		for i, h := range cur {
			queue := waiting[key(h)]
			if result[i] >= 0 || len(queue) == 0 || !allowed(prev[queue[0]], h) {
				continue
			}
			result[i] = queue[0]
			used[queue[0]] = true
			waiting[key(h)] = queue[1:]
		}
	}
	always := func(p, c model.Host) bool { return true }

	// One MAC can answer on several addresses (a router, or proxy ARP), so
	// unchanged addresses are settled before looking for moved ones.
	pass(func(h model.Host) string { return h.DeviceID() + "@" + h.IP }, always)
	pass(model.Host.DeviceID, always)

	// A failed MAC lookup turns "mac:Y" into "ip:X" or back. Two different
	// known MACs at one address really are two devices.
	pass(func(h model.Host) string { return h.IP }, func(p, c model.Host) bool {
		return p.MAC == "" || c.MAC == ""
	})
	return result
}

// Compare reports what changed from prev to cur. known holds the IDs of
// devices seen in any earlier scan. A nil prev is the baseline: with nothing
// to compare against, reporting every device as new would only be noise.
func Compare(prev, cur *model.Scan, known map[string]bool) []model.Change {
	if prev == nil || cur == nil {
		return nil
	}
	var changes []model.Change
	add := func(c model.Change) {
		c.ScanID = cur.ID
		c.At = cur.FinishedAt
		changes = append(changes, c)
	}

	matches := match(prev.Hosts, cur.Hosts)
	matchedPrev := make([]bool, len(prev.Hosts))
	present := map[string]bool{} // devices already accounted for
	comparable := portsInBoth(prev.Ports, cur.Ports)

	for i, j := range matches {
		if j < 0 {
			continue
		}
		pair := Pair{prev.Hosts[j], cur.Hosts[i]}
		matchedPrev[j] = true
		present[pair.ID()] = true
		comparePair(pair, comparable, add)
	}

	for i, h := range cur.Hosts {
		id := h.DeviceID()
		if matches[i] >= 0 || present[id] {
			continue
		}
		present[id] = true
		change := model.Change{Kind: model.DeviceJoined, DeviceID: id, IP: h.IP}
		if known[id] {
			change.Kind = model.DeviceReturned
			change.Summary = describe(h) + " came back online."
		} else {
			change.Summary = fmt.Sprintf("New device %s joined the network%s.", describe(h), openPorts(len(h.Services)))
		}
		add(change)
	}

	for j, h := range prev.Hosts {
		id := h.DeviceID()
		if matchedPrev[j] || present[id] {
			continue
		}
		present[id] = true
		add(model.Change{
			Kind: model.DeviceLeft, DeviceID: id, IP: h.IP,
			Summary: describe(h) + " is no longer responding.",
		})
	}

	sortChanges(changes)
	return changes
}

func comparePair(pair Pair, comparable map[int]bool, add func(model.Change)) {
	host := pair.Cur
	// A weaker sighting should not make the device anonymous in the summary.
	if host.Hostname == "" {
		host.Hostname = pair.Prev.Hostname
	}
	if host.Vendor == "" {
		host.Vendor = pair.Prev.Vendor
	}
	name := describe(host)
	base := model.Change{DeviceID: pair.ID(), IP: host.IP}

	if pair.Prev.IP != pair.Cur.IP {
		c := base
		c.Kind, c.Before, c.After = model.IPChanged, pair.Prev.IP, pair.Cur.IP
		c.Summary = fmt.Sprintf("%s changed address from %s to %s.", name, c.Before, c.After)
		add(c)
	}

	before, after := byPort(pair.Prev.Services), byPort(pair.Cur.Services)
	for port := range comparable {
		old, wasOpen := before[port]
		now, isOpen := after[port]
		c := base
		c.Port = port
		switch {
		case isOpen && !wasOpen:
			c.Kind, c.After = model.PortOpened, serviceText(now)
			c.Summary = fmt.Sprintf("Port %d (%s) opened on %s.", port, c.After, name)
		case wasOpen && !isOpen && pair.Cur.Unknown(port):
			continue // a sleeping phone has not closed its ports
		case wasOpen && !isOpen:
			c.Kind, c.Before = model.PortClosed, serviceText(old)
			c.Summary = fmt.Sprintf("Port %d (%s) closed on %s.", port, c.Before, name)
		case wasOpen && isOpen && serviceChanged(old, now):
			if !confirmed(now) && confirmed(old) {
				now.Name = old.Name
			}
			c.Kind, c.Before, c.After = model.ServiceChanged, serviceText(old), serviceText(now)
			c.Summary = fmt.Sprintf("Port %d on %s changed from %s to %s.", port, name, c.Before, c.After)
		default:
			continue
		}
		add(c)
	}
}

// portsInBoth keeps a changed port list from looking like changed devices:
// a port probed only once has nothing to be compared with.
func portsInBoth(a, b []int) map[int]bool {
	inA := make(map[int]bool, len(a))
	for _, p := range a {
		inA[p] = true
	}
	both := map[int]bool{}
	for _, p := range b {
		if inA[p] {
			both[p] = true
		}
	}
	return both
}

func byPort(services []model.Service) map[int]model.Service {
	m := make(map[int]model.Service, len(services))
	for _, s := range services {
		m[s.Port] = s
	}
	return m
}

// serviceChanged ignores details that went missing. A slow reply or a dropped
// banner means we learned less this time, not that the service changed. For the
// same reason names only count when a probe confirmed both of them.
func serviceChanged(old, now model.Service) bool {
	return confirmed(old) && confirmed(now) && now.Name != old.Name ||
		now.Product != "" && now.Product != old.Product ||
		now.Version != "" && now.Version != old.Version
}

// confirmed reports whether the service itself revealed its name, rather than
// the scanner guessing from the port number or giving up with "unknown".
func confirmed(s model.Service) bool {
	return !s.Guessed && s.Name != "" && s.Name != "unknown"
}

func serviceText(s model.Service) string {
	name := s.Name
	if name == "" {
		name = "unknown"
	}
	return clean(strings.Join(strings.Fields(name+" "+s.Product+" "+s.Version), " "))
}

func describe(h model.Host) string {
	if name := clean(h.Hostname); name != "" {
		return fmt.Sprintf("%s (%s)", name, h.IP)
	}
	if vendor := clean(h.Vendor); vendor != "" {
		return fmt.Sprintf("%s device (%s)", vendor, h.IP)
	}
	return h.IP
}

func openPorts(n int) string {
	switch n {
	case 0:
		return ""
	case 1:
		return " with 1 open port"
	default:
		return fmt.Sprintf(" with %d open ports", n)
	}
}

// clean guards the summaries, which get printed to terminals. Names come from
// other devices and may be hostile even if the scanner missed something.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
	if runes := []rune(s); len(runes) > maxNameRunes {
		s = string(runes[:maxNameRunes])
	}
	return strings.TrimSpace(s)
}

var kindOrder = map[model.ChangeKind]int{
	model.DeviceJoined:   0,
	model.DeviceReturned: 1,
	model.DeviceLeft:     2,
	model.IPChanged:      3,
	model.PortOpened:     4,
	model.PortClosed:     5,
	model.ServiceChanged: 6,
}

func sortChanges(changes []model.Change) {
	slices.SortStableFunc(changes, func(a, b model.Change) int {
		return cmp.Or(
			compareIP(a.IP, b.IP),
			cmp.Compare(a.DeviceID, b.DeviceID),
			cmp.Compare(kindOrder[a.Kind], kindOrder[b.Kind]),
			cmp.Compare(a.Port, b.Port),
		)
	})
}

// compareIP sorts numerically, so .9 comes before .10.
func compareIP(a, b string) int {
	x, _ := netip.ParseAddr(a)
	y, _ := netip.ParseAddr(b)
	return cmp.Or(x.Compare(y), cmp.Compare(a, b))
}
