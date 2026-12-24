package scanner

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestValidateTarget(t *testing.T) {
	tests := []struct {
		in      string
		public  bool
		want    string
		wantErr string
	}{
		{in: "192.168.1.0/24", want: "192.168.1.0/24"},
		{in: " 192.168.1.77/24 ", want: "192.168.1.0/24"},
		{in: "10.0.3.9/22", want: "10.0.0.0/22"},
		{in: "172.31.255.1", want: "172.31.255.1/32"},
		{in: "169.254.1.0/24", want: "169.254.1.0/24"},
		{in: "127.0.0.1", want: "127.0.0.1/32"},
		{in: "8.8.8.8", public: true, want: "8.8.8.8/32"},
		{in: "8.8.8.8", wantErr: "--allow-public"},
		{in: "172.32.0.1", wantErr: "public"},
		{in: "100.64.0.1", wantErr: "public"},
		{in: "10.0.0.0/21", wantErr: "too large"},
		{in: "8.0.0.0/8", public: true, wantErr: "too large"},
		{in: "224.0.0.251", public: true, wantErr: "multicast"},
		{in: "255.255.255.255", public: true, wantErr: "broadcast"},
		{in: "0.0.0.0", public: true, wantErr: "reserved"},
		{in: "", wantErr: "no target"},
		{in: "router.local", wantErr: "host names"},
		{in: "192.168.1.0/33", wantErr: "invalid network"},
		{in: "192.168.01.1", wantErr: "invalid target"},
		{in: "::1", wantErr: "IPv6"},
		{in: "::ffff:192.168.1.1", wantErr: "IPv6"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := ValidateTarget(tt.in, tt.public)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want it to mention %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || got.String() != tt.want {
				t.Fatalf("got %v, %v; want %s", got, err, tt.want)
			}
		})
	}
}

func TestHostAddrs(t *testing.T) {
	tests := []struct {
		prefix      string
		count       int
		first, last string
	}{
		{"192.168.1.0/24", 254, "192.168.1.1", "192.168.1.254"},
		{"10.0.0.0/22", 1022, "10.0.0.1", "10.0.3.254"},
		{"10.0.0.0/30", 2, "10.0.0.1", "10.0.0.2"},
		{"10.0.0.0/31", 2, "10.0.0.0", "10.0.0.1"},
		{"10.0.0.255/32", 1, "10.0.0.255", "10.0.0.255"},
	}
	for _, tt := range tests {
		got := slices.Collect(hostAddrs(netip.MustParsePrefix(tt.prefix)))
		if len(got) != tt.count || got[0].String() != tt.first || got[len(got)-1].String() != tt.last {
			t.Errorf("%s: %d addresses: %v", tt.prefix, len(got), got)
		}
	}
}

func TestPickLocalNetwork(t *testing.T) {
	addr := func(cidr string, p2p bool) localAddr {
		p := netip.MustParsePrefix(cidr)
		return localAddr{addr: p.Addr(), prefix: p.Masked(), pointToPoint: p2p}
	}
	lo, vpn := addr("127.0.0.1/8", false), addr("10.8.0.2/24", true)
	docker, lan := addr("172.17.0.1/24", false), addr("192.168.1.20/24", false)
	gw := netip.MustParseAddr("192.168.1.1")
	tests := []struct {
		name  string
		addrs []localAddr
		gw    netip.Addr
		want  string
	}{
		{"gateway wins", []localAddr{lo, vpn, docker, lan}, gw, "192.168.1.0/24"},
		{"first without gateway", []localAddr{lo, vpn, docker, lan}, netip.Addr{}, "172.17.0.0/24"},
		{"large network narrowed", []localAddr{addr("10.1.2.3/16", false)}, gw, "10.1.2.0/24"},
		{"public ignored", []localAddr{lo, addr("8.8.4.4/24", false)}, gw, ""},
	}
	for _, tt := range tests {
		got, err := pickLocalNetwork(tt.addrs, tt.gw)
		if got != tt.want || (err != nil) != (tt.want == "") {
			t.Errorf("%s: got %q, %v; want %q", tt.name, got, err, tt.want)
		}
	}
}

func TestParsePorts(t *testing.T) {
	got, err := ParsePorts("443, 22,80-82,81")
	if err != nil || !slices.Equal(got, []int{22, 80, 81, 82, 443}) {
		t.Fatalf("got %v, %v", got, err)
	}
	if got, err := ParsePorts("1-65535"); err != nil || len(got) != 65535 {
		t.Fatalf("full range: %d ports, %v", len(got), err)
	}
	if got, err := ParsePorts(" "); err != nil || !slices.Equal(got, DefaultPorts) {
		t.Fatalf("blank: %v, %v", got, err)
	}
	for _, bad := range []string{"0", "65536", "-1", "80-", "90-80", "http", "80,,81", "+80"} {
		if got, err := ParsePorts(bad); err == nil {
			t.Errorf("ParsePorts(%q) = %v, want an error", bad, got)
		}
	}
}

func TestDefaultPorts(t *testing.T) {
	if n := len(DefaultPorts); n < 85 || n > 115 {
		t.Errorf("%d default ports, want roughly 100", n)
	}
	if !slices.IsSorted(DefaultPorts) {
		t.Error("not sorted")
	}
}
