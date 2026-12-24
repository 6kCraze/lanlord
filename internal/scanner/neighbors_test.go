package scanner

import (
	"encoding/binary"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"testing"
)

func TestParseDarwinARP(t *testing.T) {
	got := parseDarwinARP([]byte(`? (192.168.1.1) at 0:1a:2b:3:4:5 on en0 ifscope [ethernet]
? (192.168.1.9) at (incomplete) on en0 ifscope [ethernet]
printer.lan (192.168.1.20) at 3C:D9:2B:a:b:c on en0 [ethernet]
? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
garbage
`))
	want := map[netip.Addr]string{
		netip.MustParseAddr("192.168.1.1"):  "00:1a:2b:03:04:05",
		netip.MustParseAddr("192.168.1.20"): "3c:d9:2b:0a:0b:0c",
	}
	if !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestParseLinuxARP(t *testing.T) {
	got := parseLinuxARP([]byte(`IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         b8:27:eb:01:02:03     *        eth0
192.168.1.2      0x1         0x0         00:00:00:00:00:00     *        eth0
192.168.1.3      0x1         0x6         AA:bb:cc:dd:ee:ff     *        eth0
192.168.1.255    0x1         0x2         ff:ff:ff:ff:ff:ff     *        eth0
`))
	want := map[netip.Addr]string{
		netip.MustParseAddr("192.168.1.1"): "b8:27:eb:01:02:03",
		netip.MustParseAddr("192.168.1.3"): "aa:bb:cc:dd:ee:ff",
	}
	if !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestParseGateway(t *testing.T) {
	want := netip.MustParseAddr("192.168.1.1")
	got, ok := parseDarwinRoute([]byte("   route to: default\ndestination: default\n    gateway: 192.168.1.1\n  interface: en0\n"))
	if !ok || got != want {
		t.Errorf("darwin: %v, %v", got, ok)
	}
	if got, ok := parseDarwinRoute([]byte("destination: default\n  interface: utun3\n")); ok {
		t.Errorf("darwin without gateway: %v", got)
	}

	b := want.As4()
	table := fmt.Sprintf("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n"+
		"eth0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\n"+
		"eth0\t00000000\t%08X\t0003\t0\t0\t0\t00000000\n", binary.NativeEndian.Uint32(b[:]))
	if got, ok := parseLinuxRoute([]byte(table)); !ok || got != want {
		t.Errorf("linux: %v, %v", got, ok)
	}
}

func TestMACHelpers(t *testing.T) {
	for _, bad := range []string{"", "0:1:2:3:4", "0:0:0:0:0:0", "1:0:5e:0:0:1", "zz:0:0:0:0:1", "100:0:0:0:0:1"} {
		if got, ok := normalizeMAC(bad); ok {
			t.Errorf("normalizeMAC(%q) = %q, want refusal", bad, got)
		}
	}
	if isRandomMAC("b8:27:eb:00:00:01") || !isRandomMAC("da:a1:19:00:00:01") || isRandomMAC("") {
		t.Error("isRandomMAC is wrong")
	}
	if v := vendorFor("b8:27:eb:00:00:01"); v != "Raspberry Pi" {
		t.Errorf("vendor = %q", v)
	}
	if v := vendorFor("02:00:00:00:00:01"); v != "" {
		t.Errorf("vendor = %q for a random MAC", v)
	}
}

func TestOUITable(t *testing.T) {
	format := regexp.MustCompile(`^[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}$`)
	for oui := range vendorByOUI {
		if !format.MatchString(oui) || isRandomMAC(oui) {
			t.Errorf("bad OUI %q", oui)
		}
	}
}
