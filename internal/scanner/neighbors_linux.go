package scanner

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

// systemNeighbors asks the kernel over netlink. /proc/net/arp is simpler but
// does not say whether an entry is still confirmed.
func systemNeighbors(context.Context) (map[netip.Addr]neighbor, error) {
	data, err := syscall.NetlinkRIB(syscall.RTM_GETNEIGH, syscall.AF_INET)
	if err != nil {
		return nil, fmt.Errorf("netlink: %w", err)
	}
	return parseNetlinkNeighbors(data)
}

func parseNetlinkNeighbors(data []byte) (map[netip.Addr]neighbor, error) {
	const (
		headerLen = 12 // struct ndmsg
		stateAt   = 8  // offset of ndm_state

		attrIP  = 1 // NDA_DST
		attrMAC = 2 // NDA_LLADDR

		reachable = 0x02               // NUD_REACHABLE
		unusable  = 0x01 | 0x20 | 0x40 // incomplete, failed, no ARP
	)
	messages, err := syscall.ParseNetlinkMessage(data)
	if err != nil {
		return nil, fmt.Errorf("netlink: %w", err)
	}
	table := make(map[netip.Addr]neighbor)
	for _, m := range messages {
		if m.Header.Type != syscall.RTM_NEWNEIGH || len(m.Data) < headerLen {
			continue
		}
		state := binary.NativeEndian.Uint16(m.Data[stateAt:])
		if state&unusable != 0 {
			continue
		}
		var ip netip.Addr
		var mac net.HardwareAddr
		// Attributes are length, type, value, padded to four bytes.
		for b := m.Data[headerLen:]; len(b) >= 4; {
			size := int(binary.NativeEndian.Uint16(b))
			if size < 4 || size > len(b) {
				break
			}
			switch value := b[4:size]; binary.NativeEndian.Uint16(b[2:]) {
			case attrIP:
				ip, _ = netip.AddrFromSlice(value)
			case attrMAC:
				mac = net.HardwareAddr(value)
			}
			b = b[min((size+3)&^3, len(b)):]
		}
		addNeighbor(table, ip.String(), mac.String(), state&reachable != 0)
	}
	return table, nil
}
