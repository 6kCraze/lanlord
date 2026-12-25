package scanner

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/6kCraze/lanlord/internal/model"
)

func reply(t testing.TB, records ...dnsmessage.Resource) []byte {
	t.Helper()
	m := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Answers: records}
	packet, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return packet
}

func record(name string, body dnsmessage.ResourceBody) dnsmessage.Resource {
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET}, Body: body}
}

func ptr(target string) *dnsmessage.PTRResource {
	return &dnsmessage.PTRResource{PTR: dnsmessage.MustNewName(target)}
}

func TestParseNames(t *testing.T) {
	host := record("9.1.168.192.in-addr.arpa.", ptr("Mayas-iPhone.local."))
	airplay := record("_airplay._tcp.local.", ptr("Living Room TV._airplay._tcp.local."))
	cast := record("Chromecast-1f3a._googlecast._tcp.local.", &dnsmessage.TXTResource{TXT: []string{"id=1f3a", "fn=Kitchen speaker"}})
	for _, tt := range []struct {
		name, want string
		packet     []byte
		rank       int
	}{
		{"host name", "Mayas-iPhone.local", reply(t, host), nameHost},
		{"service beats host", "Living Room TV", reply(t, host, airplay), nameService},
		{"friendly beats service", "Kitchen speaker", reply(t, airplay, cast), nameFriendly},
		{"escape codes", "evil", reply(t, record("_airplay._tcp.local.", ptr("\x1b[31mevil\x07._airplay._tcp.local."))), nameService},
		{"unrelated service", "", reply(t, record("_http._tcp.local.", ptr("SN12345._http._tcp.local."))), 0},
		{"garbage", "", []byte("nope"), 0},
		{"a query, not a reply", "", nameQueries(nil)[0], 0},
	} {
		if got, rank := parseNames(tt.packet); got != tt.want || rank != tt.rank {
			t.Errorf("%s: got %q rank %d", tt.name, got, rank)
		}
	}
}

func TestNameQueries(t *testing.T) {
	addrs := make([]netip.Addr, 50)
	for i := range addrs {
		addrs[i] = netip.AddrFrom4([4]byte{192, 168, 1, byte(i)})
	}
	asked := map[string]bool{}
	for _, packet := range nameQueries(addrs) {
		var m dnsmessage.Message
		if err := m.Unpack(packet); err != nil || len(packet) > 1400 {
			t.Fatalf("%d bytes, %v", len(packet), err)
		}
		for _, q := range m.Questions {
			asked[q.Name.String()] = true
		}
	}
	if len(asked) != 50+len(namedServices) || !asked["49.1.168.192.in-addr.arpa."] {
		t.Errorf("asked %d names", len(asked))
	}
}

func TestScanUsesAnnouncedNames(t *testing.T) {
	f := &fakeNet{refuses: map[string]bool{"192.168.1.1": true, "192.168.1.9": true}}
	s := f.scanner()
	s.names = func(ctx context.Context, known func() []netip.Addr, found func(netip.Addr, string, int)) {
		found(netip.MustParseAddr("192.168.1.1"), "technical.local", nameHost) // reverse DNS already knows router.lan
		found(netip.MustParseAddr("192.168.1.9"), "Maya's iPad", nameService)
		found(netip.MustParseAddr("192.168.1.9"), "Mayas-iPad.local", nameHost)
		found(netip.MustParseAddr("10.0.0.1"), "stranger", nameService)
		<-ctx.Done()
	}
	scan, err := s.Scan(t.Context(), model.ScanOptions{Target: "192.168.1.0/28", Ports: []int{22}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(scan.Hosts) != 2 || scan.Hosts[0].Hostname != "router.lan" || scan.Hosts[1].Hostname != "Maya's iPad" {
		t.Errorf("hosts %+v", scan.Hosts)
	}
}

func TestParseVendorFile(t *testing.T) {
	got := parseVendorFile(strings.NewReader("# comment\nB827EB Raspberry Pi Foundation\n8C1F64ABC Tiny Maker\nbad\n"))
	if len(got) != 2 || got["b827eb"] != "Raspberry Pi Foundation" || got["8c1f64abc"] != "Tiny Maker" {
		t.Errorf("got %q", got)
	}
}

func FuzzParseNames(f *testing.F) {
	f.Add(reply(f, record("_airplay._tcp.local.", ptr("TV._airplay._tcp.local."))))
	f.Fuzz(func(t *testing.T, packet []byte) {
		if name, rank := parseNames(packet); strings.ContainsAny(name, "\x00\x07\x1b\r\n") || (name == "") != (rank == 0) {
			t.Errorf("%q rank %d", name, rank)
		}
	})
}
