package scanner

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// minPrefixBits caps a scan at 1024 addresses. Home networks are /24; a much
// larger range is nearly always a typo.
const minPrefixBits = 22

var (
	privateRanges = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("127.0.0.0/8"),
	}
	// neverScan has no ordinary hosts in it, so no flag unlocks it.
	neverScan = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("224.0.0.0/3"), // multicast, reserved, broadcast
	}
)

// ValidateTarget parses a single IPv4 address or CIDR block and rejects
// anything Lanlord should not scan. The result is masked to its network.
func ValidateTarget(target string, allowPublic bool) (netip.Prefix, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return netip.Prefix{}, errors.New("no target given: use an address such as 192.168.1.10 or a network such as 192.168.1.0/24")
	}
	var prefix netip.Prefix
	if strings.Contains(target, "/") {
		p, err := netip.ParsePrefix(target)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid network %q: expected something like 192.168.1.0/24", target)
		}
		prefix = p.Masked()
	} else {
		a, err := netip.ParseAddr(target)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid target %q: expected an IPv4 address or network (host names are not accepted)", target)
		}
		prefix = netip.PrefixFrom(a, a.BitLen())
	}
	if !prefix.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("target %q is IPv6: only IPv4 is supported", target)
	}
	if prefix.Bits() < minPrefixBits {
		return netip.Prefix{}, fmt.Errorf("network %s is too large: the maximum is /%d (1024 addresses)", prefix, minPrefixBits)
	}
	for _, r := range neverScan {
		if r.Overlaps(prefix) {
			return netip.Prefix{}, fmt.Errorf("%s is a reserved, multicast or broadcast range and cannot be scanned", prefix)
		}
	}
	if !allowPublic && !isPrivate(prefix) {
		return netip.Prefix{}, fmt.Errorf("%s is a public address range: Lanlord scans private networks only (the terminal command has --allow-public, for systems you own or may test)", prefix)
	}
	return prefix, nil
}

// isPrivate reports whether all of prefix is private. Checking the first
// address is enough: a /22 or smaller cannot straddle these larger ranges.
func isPrivate(prefix netip.Prefix) bool {
	return slices.ContainsFunc(privateRanges, func(r netip.Prefix) bool {
		return r.Contains(prefix.Addr())
	})
}

// isHostAddr reports whether a is a usable host address inside prefix. The
// first and last address are the network and broadcast addresses, except in
// /31 and /32 blocks, which have neither.
func isHostAddr(prefix netip.Prefix, a netip.Addr) bool {
	if !prefix.Contains(a) {
		return false
	}
	if prefix.Bits() >= 31 {
		return true
	}
	return prefix.Contains(a.Prev()) && prefix.Contains(a.Next())
}

func hostAddrs(prefix netip.Prefix) iter.Seq[netip.Addr] {
	return func(yield func(netip.Addr) bool) {
		for a := prefix.Addr(); prefix.Contains(a); a = a.Next() {
			if isHostAddr(prefix, a) && !yield(a) {
				return
			}
		}
	}
}

// targetString is the canonical spelling of a target. Scans are compared with
// earlier scans of the same target, so "192.168.1.7/24" must equal
// "192.168.1.0/24".
func targetString(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// localAddr is one IPv4 address configured on this machine.
type localAddr struct {
	addr         netip.Addr
	prefix       netip.Prefix
	mac          string // empty for loopback and tunnels
	pointToPoint bool
}

func systemLocalAddrs() ([]localAddr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list network interfaces: %w", err)
	}
	var out []localAddr
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue // the interface vanished between the two calls
		}
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err != nil || !p.Addr().Is4() {
				continue
			}
			mac, _ := normalizeMAC(ifc.HardwareAddr.String())
			out = append(out, localAddr{
				addr:         p.Addr(),
				prefix:       p.Masked(),
				mac:          mac,
				pointToPoint: ifc.Flags&net.FlagPointToPoint != 0,
			})
		}
	}
	return out, nil
}

// LocalNetwork returns the private network this machine is attached to, as a
// CIDR string that ValidateTarget accepts.
func LocalNetwork() (string, error) {
	addrs, err := systemLocalAddrs()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	gw, _ := systemGateway(ctx) // only a hint; the zero Addr matches nothing
	return pickLocalNetwork(addrs, gw)
}

// pickLocalNetwork prefers the network holding the default gateway, because a
// machine may also have Docker, VM or VPN interfaces with private addresses.
func pickLocalNetwork(addrs []localAddr, gateway netip.Addr) (string, error) {
	var best *localAddr
	for i := range addrs {
		a := &addrs[i]
		if a.pointToPoint || !a.addr.IsPrivate() || a.prefix.Bits() > 30 {
			continue
		}
		if a.prefix.Contains(gateway) {
			best = a
			break
		}
		if best == nil {
			best = a
		}
	}
	if best == nil {
		return "", errors.New("no private IPv4 network found: connect to a network or give a target explicitly")
	}
	p := best.prefix
	if p.Bits() < minPrefixBits {
		// Too big to scan whole, so take the /24 around this machine.
		p = netip.PrefixFrom(best.addr, 24).Masked()
	}
	return p.String(), nil
}
