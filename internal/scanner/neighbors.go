package scanner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// systemNeighbors reads the kernel's ARP cache as IP to MAC. Reading it needs
// no privileges, unlike sending ARP requests ourselves.
//
// Limitation: the cache remembers. A device that left up to about 20 minutes
// ago can still be listed, so a host known only from this table (no TCP
// answer) may be reported slightly after it has gone.
func systemNeighbors(ctx context.Context) (map[netip.Addr]string, error) {
	switch runtime.GOOS {
	case "darwin":
		// Absolute path so a modified PATH cannot substitute another program.
		out, err := runCommand(ctx, "/usr/sbin/arp", "-an")
		if err != nil {
			return nil, err
		}
		return parseDarwinARP(out), nil
	case "linux":
		data, err := os.ReadFile("/proc/net/arp")
		if err != nil {
			return nil, err
		}
		return parseLinuxARP(data), nil
	}
	return nil, fmt.Errorf("reading the ARP table is not supported on %s", runtime.GOOS)
}

// systemGateway returns the default IPv4 gateway, or false if there is none
// or it cannot be determined.
func systemGateway(ctx context.Context) (netip.Addr, bool) {
	switch runtime.GOOS {
	case "darwin":
		out, err := runCommand(ctx, "/sbin/route", "-n", "get", "default")
		if err != nil {
			return netip.Addr{}, false
		}
		return parseDarwinRoute(out)
	case "linux":
		data, err := os.ReadFile("/proc/net/route")
		if err != nil {
			return netip.Addr{}, false
		}
		return parseLinuxRoute(data)
	}
	return netip.Addr{}, false
}

func runCommand(ctx context.Context, path string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, args...).Output()
	if err != nil {
		return nil, fmt.Errorf("run %s: %w", path, err)
	}
	return out, nil
}

// "? (192.168.1.1) at 0:1a:2b:3:4:5 on en0 ifscope [ethernet]"
var darwinARPLine = regexp.MustCompile(`\(([0-9.]+)\) at ([0-9a-fA-F:]+) on `)

func parseDarwinARP(out []byte) map[netip.Addr]string {
	table := make(map[netip.Addr]string)
	for _, m := range darwinARPLine.FindAllSubmatch(out, -1) {
		addNeighbor(table, string(m[1]), string(m[2]))
	}
	return table
}

func parseLinuxARP(data []byte) map[netip.Addr]string {
	table := make(map[netip.Addr]string)
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		// IP address, HW type, Flags, HW address, Mask, Device
		f := strings.Fields(sc.Text())
		if len(f) < 6 {
			continue
		}
		flags, err := strconv.ParseUint(f[2], 0, 32)
		const complete = 0x2 // ATF_COM
		if err != nil || flags&complete == 0 {
			continue
		}
		addNeighbor(table, f[0], f[3])
	}
	return table
}

// addNeighbor stores an entry if it describes one real device.
func addNeighbor(table map[netip.Addr]string, ip, rawMAC string) {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is4() || addr.IsMulticast() {
		return
	}
	mac, ok := normalizeMAC(rawMAC)
	if !ok {
		return
	}
	if _, exists := table[addr]; !exists {
		table[addr] = mac
	}
}

// normalizeMAC lower-cases and zero-pads a MAC. macOS prints "0:1a:2b:3:4:5",
// which net.ParseMAC rejects. Group addresses (multicast and broadcast) and
// the all-zero placeholder are refused.
func normalizeMAC(s string) (string, bool) {
	parts := strings.Split(s, ":")
	if len(parts) != 6 {
		return "", false
	}
	var b [6]byte
	for i, p := range parts {
		v, err := strconv.ParseUint(p, 16, 8)
		if err != nil {
			return "", false
		}
		b[i] = byte(v)
	}
	const groupBit = 0x01
	if b == [6]byte{} || b[0]&groupBit != 0 {
		return "", false
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5]), true
}

// isRandomMAC reports whether the locally administered bit is set. Phones and
// laptops use such addresses to avoid being tracked between networks; virtual
// machines and containers set the bit too.
func isRandomMAC(mac string) bool {
	if len(mac) < 2 {
		return false
	}
	v, err := strconv.ParseUint(mac[:2], 16, 8)
	return err == nil && v&0x02 != 0
}

var darwinGatewayLine = regexp.MustCompile(`(?m)^\s*gateway:\s*([0-9.]+)\s*$`)

func parseDarwinRoute(out []byte) (netip.Addr, bool) {
	m := darwinGatewayLine.FindSubmatch(out)
	if m == nil {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(string(m[1]))
	return a, err == nil
}

func parseLinuxRoute(data []byte) (netip.Addr, bool) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		// Iface Destination Gateway Flags RefCnt Use Metric Mask ...
		f := strings.Fields(sc.Text())
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(f[3], 16, 32)
		const viaGateway = 0x2 // RTF_GATEWAY
		if err != nil || flags&viaGateway == 0 {
			continue
		}
		v, err := strconv.ParseUint(f[2], 16, 32)
		if err != nil {
			continue
		}
		// The kernel prints the big-endian address as a native integer.
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], uint32(v))
		return netip.AddrFrom4(b), true
	}
	return netip.Addr{}, false
}
