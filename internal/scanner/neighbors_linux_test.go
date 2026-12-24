package scanner

import (
	"encoding/binary"
	"maps"
	"net/netip"
	"syscall"
	"testing"
)

func TestParseNetlinkNeighbors(t *testing.T) {
	entry := func(last byte, state uint16) []byte {
		body := make([]byte, 12)
		binary.NativeEndian.PutUint16(body[8:], state)
		attr := func(kind uint16, value ...byte) {
			b := binary.NativeEndian.AppendUint16(nil, uint16(4+len(value)))
			b = append(binary.NativeEndian.AppendUint16(b, kind), value...)
			for len(b)%4 != 0 {
				b = append(b, 0)
			}
			body = append(body, b...)
		}
		attr(1, 192, 168, 1, last)
		attr(2, 0xb8, 0x27, 0xeb, 0, 0, last)
		msg := binary.NativeEndian.AppendUint32(nil, uint32(16+len(body)))
		msg = binary.NativeEndian.AppendUint16(msg, syscall.RTM_NEWNEIGH)
		return append(append(msg, make([]byte, 10)...), body...)
	}
	var data []byte
	for last, state := range map[byte]uint16{1: 0x02, 2: 0x04, 3: 0x20, 4: 0x01} { // reachable, stale, failed, incomplete
		data = append(data, entry(last, state)...)
	}
	got, err := parseNetlinkNeighbors(data)
	want := map[netip.Addr]neighbor{
		netip.MustParseAddr("192.168.1.1"): {"b8:27:eb:00:00:01", true},
		netip.MustParseAddr("192.168.1.2"): {"b8:27:eb:00:00:02", false},
	}
	if err != nil || !maps.Equal(got, want) {
		t.Errorf("got %v, %v, want %v", got, err, want)
	}
	if _, err := systemNeighbors(t.Context()); err != nil {
		t.Errorf("real table: %v", err)
	}
}
