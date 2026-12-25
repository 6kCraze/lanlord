package scanner

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Names found over multicast DNS (Bonjour), from weakest to strongest.
const (
	nameHost     = iota + 1 // "Mayas-iPhone.local", a technical name
	nameService             // "Maya's MacBook", what the device calls itself
	nameFriendly            // the "fn" field Google devices use for the chosen name
)

// namedServices are Bonjour services whose instance name is the device's own
// name. Many others use serial numbers.
var namedServices = []string{
	"_airplay._tcp.local.", "_companion-link._tcp.local.", "_googlecast._tcp.local.",
	"_ipp._tcp.local.", "_smb._tcp.local.", "_sonos._tcp.local.",
}

var mdnsGroup = &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}

const (
	mdnsRounds   = 4 // UDP gets lost, and phones wake up slowly
	mdnsInterval = time.Second
	mdnsPerQuery = 20 // questions in one packet, to stay under the usual MTU
)

// systemNames asks devices for their names until ctx ends. known returns the
// addresses found so far. Answers are matched to a device by the address they
// came from, not by what they claim, so a device can only name itself.
func systemNames(ctx context.Context, known func() []netip.Addr, found func(from netip.Addr, name string, rank int)) {
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return // names are a convenience; a scan works without them
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	go func() {
		for range mdnsRounds {
			for _, packet := range nameQueries(known()) {
				_, _ = conn.WriteToUDP(packet, mdnsGroup)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(mdnsInterval):
			}
		}
	}()

	buf := make([]byte, 9000) // the largest packet multicast DNS allows
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		if name, rank := parseNames(buf[:n]); rank > 0 {
			found(from.Addr().Unmap(), name, rank)
		}
	}
}

// nameQueries asks for the named services, and for the host name behind each
// address.
func nameQueries(addrs []netip.Addr) [][]byte {
	names := slices.Clone(namedServices)
	for _, a := range addrs {
		b := a.As4()
		names = append(names, netip.AddrFrom4([4]byte{b[3], b[2], b[1], b[0]}).String()+".in-addr.arpa.")
	}
	const unicastReply = 1 << 15 // answer us directly, not the whole network
	var packets [][]byte
	for chunk := range slices.Chunk(names, mdnsPerQuery) {
		var m dnsmessage.Message
		for _, s := range chunk {
			name, err := dnsmessage.NewName(s)
			if err != nil {
				continue
			}
			m.Questions = append(m.Questions, dnsmessage.Question{Name: name, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET | unicastReply})
		}
		if packet, err := m.Pack(); err == nil {
			packets = append(packets, packet)
		}
	}
	return packets
}

// parseNames returns the best name in a reply, with rank 0 if there is none.
func parseNames(packet []byte) (best string, rank int) {
	var m dnsmessage.Message
	if err := m.Unpack(packet); err != nil || !m.Response {
		return "", 0
	}
	offer := func(name string, r int) {
		if name = sanitize(name, 63); name != "" && r > rank {
			best, rank = name, r
		}
	}
	for _, rr := range slices.Concat(m.Answers, m.Additionals) {
		owner := strings.ToLower(rr.Header.Name.String())
		switch body := rr.Body.(type) {
		case *dnsmessage.PTRResource:
			target := body.PTR.String()
			if strings.HasSuffix(owner, ".in-addr.arpa.") {
				offer(cleanHostname(target), nameHost)
			} else if slices.Contains(namedServices, owner) && owner != "_googlecast._tcp.local." {
				// "Maya's MacBook._airplay._tcp.local."
				if len(target) > len(owner)+1 && strings.EqualFold(target[len(target)-len(owner):], owner) {
					offer(strings.ReplaceAll(target[:len(target)-len(owner)-1], `\`, ""), nameService)
				}
			}
		case *dnsmessage.AResource:
			if strings.HasSuffix(owner, ".local.") {
				offer(cleanHostname(rr.Header.Name.String()), nameHost)
			}
		case *dnsmessage.TXTResource:
			if !strings.HasSuffix(owner, "._googlecast._tcp.local.") {
				continue
			}
			for _, field := range body.TXT {
				if name, ok := strings.CutPrefix(field, "fn="); ok {
					offer(name, nameFriendly)
				}
			}
		}
	}
	return best, rank
}
